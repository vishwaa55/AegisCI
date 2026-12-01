import os
import sys
import uuid
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from backend.database import SessionLocal, init_db
from backend.models import ExecutionEvent, HumanResolution, Incident
from backend.services.event_recorder import record_execution_event


def seed():
    init_db()
    db = SessionLocal()

    ids = ["esc_func_3attempts", "esc_sec_incomplete", "esc_resolved_initial"]
    db.query(HumanResolution).filter(HumanResolution.run_id.in_(ids)).delete(synchronize_session=False)
    db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(ids)).delete(synchronize_session=False)
    db.query(Incident).filter(Incident.id.in_(ids)).delete(synchronize_session=False)
    db.commit()

    now = datetime.now(timezone.utc)

    # 1. Functional incident escalated after 3 attempts
    inc1 = Incident(
        id="esc_func_3attempts",
        repo="octocat/Hello-World",
        branch="main",
        commit_sha="aa11bb22cc33dd44",
        pipeline="functional",
        diagnosis_category="test_assertion_failure",
        attempts_made=3,
        max_attempts=3,
        final_outcome="escalated",
        started_at=now - timedelta(minutes=10),
        finished_at=now - timedelta(minutes=5),
        notes="Escalated incident after 3 failed attempts. No PR opened. Developer intervention required.",
    )
    db.add(inc1)

    # 2. Security incident escalated with incomplete evidence
    inc2 = Incident(
        id="esc_sec_incomplete",
        repo="octocat/Hello-World",
        branch="release/v2",
        commit_sha="bb22cc33dd44ee55",
        pipeline="security",
        diagnosis_category="security_finding",
        attempts_made=2,
        max_attempts=3,
        final_outcome="security_escalated",
        started_at=now - timedelta(minutes=20),
        finished_at=now - timedelta(minutes=15),
        notes="Security remediation escalated after validation failure.",
    )
    db.add(inc2)

    # 3. Resolved incident
    inc3 = Incident(
        id="esc_resolved_initial",
        repo="octocat/Hello-World",
        branch="main",
        commit_sha="cc33dd44ee55ff66",
        pipeline="functional",
        diagnosis_category="dependency_error",
        attempts_made=3,
        max_attempts=3,
        final_outcome="escalated",
        started_at=now - timedelta(hours=2),
        finished_at=now - timedelta(hours=1, minutes=50),
        notes="Escalated due to pinned lockfile mismatch.",
    )
    db.add(inc3)
    db.commit()

    diff_patch = """--- a/src/billing.py
+++ b/src/billing.py
@@ -22,4 +22,5 @@ def compute_tax(amount, rate):
-    return round(amount * rate, 2)
+    if amount < 0:
+        raise ValueError("Negative amount")
+    return round(amount * rate, 2)"""

    # Events for esc_func_3attempts (3 attempts)
    for att in (1, 2, 3):
        if att > 1:
            record_execution_event(
                run_id="esc_func_3attempts",
                event_type="retry_started",
                stage="proposal",
                agent="fix_proposer",
                attempt=att,
                status="retry",
                title=f"Retry attempt {att:02d} started",
                summary=f"Previous candidate failed unit tests in test_billing.py (Attempt {att - 1:02d}).",
            )
        record_execution_event(
            run_id="esc_func_3attempts",
            event_type="diagnosis_completed",
            stage="diagnosis",
            agent="diagnosis",
            attempt=att,
            status="passed",
            title="Diagnosis completed",
            summary="Identified rounding edge case in compute_tax.",
            details={"root_cause": "Floating-point rounding error when tax rate is 0.0825."},
        )
        record_execution_event(
            run_id="esc_func_3attempts",
            event_type="fix_proposed",
            stage="proposal",
            agent="fix_proposer",
            attempt=att,
            status="proposed",
            title=f"Candidate patch proposed (Attempt {att:02d})",
            summary="Added negative amount guard and rounding adjustment.",
            details={"diff": diff_patch},
        )
        record_execution_event(
            run_id="esc_func_3attempts",
            event_type="sandbox_tests_completed",
            stage="verification",
            agent="reviewer",
            attempt=att,
            status="failed",
            title=f"Sandbox tests failed (Attempt {att:02d})",
            summary="12 passed, 1 failed in tests/test_billing.py",
            details={
                "tests_run": 13,
                "tests_passed": 12,
                "tests_failed": 1,
                "tests_skipped": 0,
                "validated": False,
                "validation_reason": "test_compute_tax_precision failed",
                "test_output": "FAILED tests/test_billing.py::test_compute_tax_precision - AssertionError: 8.25 != 8.26",
            },
        )
        record_execution_event(
            run_id="esc_func_3attempts",
            event_type="reviewer_decision",
            stage="reviewer",
            agent="reviewer",
            attempt=att,
            status="rejected",
            title=f"Reviewer rejected candidate (Attempt {att:02d})",
            summary="Validation failed: test_compute_tax_precision failed",
            details={
                "rejection_reason": "test_compute_tax_precision failed",
                "feedback_for_next_attempt": "Use Decimal.quantize instead of built-in round()." if att < 3 else None,
            },
        )

    record_execution_event(
        run_id="esc_func_3attempts",
        event_type="escalated",
        stage="resolution",
        agent="reviewer",
        attempt=3,
        status="escalated",
        title="Escalated for human review",
        summary="Escalated incident after 3 failed attempts. No PR opened. Developer intervention required.",
        details={
            "attempts": 3,
            "max_attempts": 3,
            "reason": "Escalated incident after 3 failed attempts. No PR opened. Developer intervention required.",
            "controller_decision": "escalate",
            "termination_condition": "Max attempts (3) exhausted",
            "last_failed_validation": "test_compute_tax_precision failed",
            "rejection_rationale": "Built-in float round() fails banker's rounding precision check.",
            "final_attempt_outcome": "Attempt 3 failed (test_compute_tax_precision failed)",
        },
    )

    # Events for esc_sec_incomplete (with Semgrep finding & XSS-like plain-text test)
    record_execution_event(
        run_id="esc_sec_incomplete",
        event_type="finding_parsed",
        stage="scan",
        agent="attacker",
        round_num=1,
        status="passed",
        title="Path traversal vulnerability detected",
        summary="Unsanitized user path passed to send_file.",
        details={
            "severity": "HIGH",
            "cwe": "CWE-22",
            "rule_id": "python.flask.security.audit.send-file-path-traversal",
            "file": "app/routes/files.py",
            "line": 44,
        },
    )
    record_execution_event(
        run_id="esc_sec_incomplete",
        event_type="defender_proposal",
        stage="defense",
        agent="defender_a",
        round_num=1,
        status="proposed",
        title="Defender A proposal",
        summary="Use werkzeug.utils.safe_join.",
        discriminator="defender_a",
    )
    record_execution_event(
        run_id="esc_sec_incomplete",
        event_type="judge_decision",
        stage="judge",
        agent="judge",
        round_num=1,
        status="rejected",
        title="Judge rejected round 1",
        summary="Semgrep check still flags dynamic path segment.",
        details={"validated": False, "judge_decision": {"decision": "REJECTED", "rationale": "Path validation incomplete."}},
    )
    record_execution_event(
        run_id="esc_sec_incomplete",
        event_type="escalated",
        stage="resolution",
        agent="judge",
        round_num=2,
        status="escalated",
        title="Escalated for human review",
        summary="Security remediation escalated after validation failure.",
        details={
            "reason": "Security remediation escalated after validation failure.",
            "termination_condition": "Validation gate failed on round 2",
        },
    )

    # Events & resolution for esc_resolved_initial
    record_execution_event(
        run_id="esc_resolved_initial",
        event_type="escalated",
        stage="resolution",
        agent="reviewer",
        attempt=3,
        status="escalated",
        title="Escalated for human review",
        summary="Escalated due to pinned lockfile mismatch.",
        details={"reason": "Escalated due to pinned lockfile mismatch."},
    )
    db.add(
        HumanResolution(
            run_id="esc_resolved_initial",
            note="Updated poetry.lock manually and verified CI green on main.",
            reference_url="https://github.com/octocat/Hello-World/pull/101",
            idempotency_key=str(uuid.uuid4()),
        )
    )
    db.commit()
    db.close()
    print("Seeded escalation test runs successfully.")


if __name__ == "__main__":
    seed()

