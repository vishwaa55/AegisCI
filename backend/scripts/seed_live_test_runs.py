import os
import sys
from datetime import datetime, timezone

# Add workspace root to sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '../..')))

from backend.database import SessionLocal, init_db
from backend.models import Incident, ExecutionEvent
from backend.services.event_recorder import record_execution_event


def seed():
    init_db()
    db = SessionLocal()

    # 1. Running Run
    run_id_running = "test_run_running"
    db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id_running).delete()
    db.query(Incident).filter(Incident.id == run_id_running).delete()
    db.commit()

    inc_running = Incident(
        id=run_id_running,
        repo="octocat/Hello-World",
        branch="main",
        commit_sha="e0a1b2c3d4e5f67890123456789abcdef0123456",
        pipeline="functional",
        final_outcome="pending",
        started_at=datetime.now(timezone.utc),
        notes="Remediation in progress",
        max_attempts=3,
        failed_event_writes=0,
    )
    db.add(inc_running)
    db.commit()

    record_execution_event(
        run_id=run_id_running,
        event_type="failure_received",
        stage="intake",
        agent="BuildMonitor",
        attempt=1,
        status="running",
        title="CI build failure received",
        summary="Received failure log from automated build workflow.",
    )
    record_execution_event(
        run_id=run_id_running,
        event_type="log_preprocessing",
        stage="intake",
        agent="BuildMonitor",
        attempt=1,
        status="completed",
        title="Log preprocessing complete",
        summary="Extracted relevant stack trace and error frames from test log.",
        details={"log_excerpt": "FAILED tests/test_calc.py::test_add - TypeError: unsupported operand type(s)"},
    )
    record_execution_event(
        run_id=run_id_running,
        event_type="diagnosis_started",
        stage="diagnosis",
        agent="DiagnosisAgent",
        attempt=1,
        status="running",
        title="Root cause diagnosis started",
        summary="Analyzing failure trace against repository source files.",
    )
    record_execution_event(
        run_id=run_id_running,
        event_type="diagnosis_completed",
        stage="diagnosis",
        agent="DiagnosisAgent",
        attempt=1,
        status="passed",
        title="Diagnosis completed",
        summary="Identified missing type coercion in add function.",
        details={
            "root_cause": "The add function expected integer inputs but received string representations without coercion.",
            "classification": "Type Handling Error",
            "affected_files": ["src/calculator.py"],
        },
    )

    # 2. Completed Functional Run
    run_id_func = "test_run_functional_completed"
    db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id_func).delete()
    db.query(Incident).filter(Incident.id == run_id_func).delete()
    db.commit()

    sample_diff = """--- a/src/calculator.py
+++ b/src/calculator.py
@@ -10,4 +10,6 @@ def add(a, b):
-    return a + b
+    # Coerce to numeric values before addition
+    val_a = float(a) if isinstance(a, str) else a
+    val_b = float(b) if isinstance(b, str) else b
+    return val_a + val_b"""

    inc_func = Incident(
        id=run_id_func,
        repo="octocat/Hello-World",
        branch="main",
        commit_sha="e0a1b2c3d4e5f67890123456789abcdef0123457",
        pipeline="functional",
        final_outcome="completed",
        started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc),
        pr_link="https://github.com/octocat/Hello-World/pull/42",
        notes="Automated remediation passed all verification checks.",
        max_attempts=3,
        failed_event_writes=0,
    )
    db.add(inc_func)
    db.commit()

    record_execution_event(
        run_id=run_id_func,
        event_type="failure_received",
        stage="intake",
        agent="BuildMonitor",
        attempt=1,
        status="running",
        title="CI build failure received",
        summary="Received failure log from automated build workflow.",
    )
    record_execution_event(
        run_id=run_id_func,
        event_type="diagnosis_completed",
        stage="diagnosis",
        agent="DiagnosisAgent",
        attempt=1,
        status="passed",
        title="Diagnosis completed",
        summary="Identified type mismatch in input arguments.",
        details={
            "root_cause": "Unchecked type assertion in calculator addition function.",
            "classification": "Type Error",
            "affected_files": ["src/calculator.py"],
        },
    )
    record_execution_event(
        run_id=run_id_func,
        event_type="fix_proposed",
        stage="proposal",
        agent="FixProposer",
        attempt=1,
        status="proposed",
        title="Patch proposed",
        summary="Generated candidate patch with type coercion guardrails.",
        details={"diff": sample_diff, "file": "src/calculator.py"},
    )
    record_execution_event(
        run_id=run_id_func,
        event_type="patch_applied",
        stage="verification",
        agent="Reviewer",
        attempt=1,
        status="passed",
        title="Patch applied to isolated sandbox",
        summary="Candidate diff applied cleanly with zero reject hunks.",
    )
    record_execution_event(
        run_id=run_id_func,
        event_type="sandbox_tests_completed",
        stage="verification",
        agent="Reviewer",
        attempt=1,
        status="passed",
        title="Sandbox test execution passed",
        summary="All test suites executed with 14 passed and 0 failures.",
        details={
            "tests_run": 14,
            "tests_passed": 14,
            "tests_failed": 0,
            "tests_skipped": 0,
            "validated": True,
            "test_output": "============================= test session starts ==============================\ncollecting ... collected 14 items\ntests/test_calc.py ............                                          [100%]\n============================== 14 passed in 0.42s ==============================",
        },
    )
    record_execution_event(
        run_id=run_id_func,
        event_type="reviewer_decision",
        stage="verification",
        agent="Reviewer",
        attempt=1,
        status="approved",
        title="Reviewer approved remediation",
        summary="Patch satisfies all invariants and introduces no regressions.",
        details={"reviewer_reasoning": "Patch is minimal, preserves type invariants, and all regression tests pass."},
    )
    record_execution_event(
        run_id=run_id_func,
        event_type="pr_created",
        stage="resolution",
        agent="Reviewer",
        attempt=1,
        status="completed",
        title="Pull request published",
        summary="Created remediation PR on repository branch.",
        details={"pr_url": "https://github.com/octocat/Hello-World/pull/42"},
    )
    record_execution_event(
        run_id=run_id_func,
        event_type="final_outcome",
        stage="resolution",
        agent="Reviewer",
        attempt=1,
        status="completed",
        title="Run finalized",
        summary="Remediation cycle completed successfully.",
    )

    # 3. Completed Security Run
    run_id_sec = "test_run_security_completed"
    db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id_sec).delete()
    db.query(Incident).filter(Incident.id == run_id_sec).delete()
    db.commit()

    sample_sec_diff = """--- a/backend/db.py
+++ b/backend/db.py
@@ -85,4 +85,5 @@ def get_user_record(username):
-    query = f"SELECT * FROM users WHERE username = '{username}'"
-    return db.execute(query).fetchall()
+    query = "SELECT * FROM users WHERE username = :username"
+    return db.execute(query, {"username": username}).fetchall()"""

    inc_sec = Incident(
        id=run_id_sec,
        repo="octocat/Hello-World",
        branch="main",
        commit_sha="e0a1b2c3d4e5f67890123456789abcdef0123458",
        pipeline="security",
        final_outcome="completed",
        started_at=datetime.now(timezone.utc),
        finished_at=datetime.now(timezone.utc),
        pr_link="https://github.com/octocat/Hello-World/pull/43",
        notes="Security vulnerability remediated and verified through all 5 deterministic gates.",
        max_attempts=3,
        failed_event_writes=0,
    )
    db.add(inc_sec)
    db.commit()

    record_execution_event(
        run_id=run_id_sec,
        event_type="security_run_started",
        stage="scan",
        agent="AttackerAgent",
        round_num=1,
        status="running",
        title="Security remediation pipeline initiated",
        summary="Static analysis and vulnerability triage started.",
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="finding_parsed",
        stage="scan",
        agent="AttackerAgent",
        round_num=1,
        status="passed",
        title="Vulnerability identified",
        summary="Semgrep detected SQL injection vulnerability.",
        details={
            "rule_id": "python.lang.security.injection.sql-injection",
            "cwe": "CWE-89",
            "severity": "HIGH",
            "file": "backend/db.py",
            "line": 88,
        },
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="attacker_analysis",
        stage="attack",
        agent="AttackerAgent",
        round_num=1,
        status="completed",
        title="Attacker exploit analysis completed",
        summary="Constructed functional exploit payload targeting SQL injection point.",
        details={
            "exploit_scenario": "Arbitrary parameter values can escape the SQL statement context and exfiltrate credentials table.",
        },
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="defender_proposal",
        stage="defense",
        agent="Defender_A",
        round_num=1,
        status="proposed",
        title="Defender A proposed patch",
        summary="Parameterized SQL query with bound parameters.",
        details={"diff": sample_sec_diff, "file": "backend/db.py"},
        discriminator="Defender_A",
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="defender_proposal",
        stage="defense",
        agent="Defender_B",
        round_num=1,
        status="proposed",
        title="Defender B proposed patch",
        summary="String sanitization with regex pattern.",
        details={"diff": sample_sec_diff, "file": "backend/db.py"},
        discriminator="Defender_B",
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="candidate_selected",
        stage="judge",
        agent="JudgeAgent",
        round_num=1,
        status="passed",
        title="Candidate patch selected",
        summary="Defender A candidate selected for deterministic validation.",
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="judge_decision",
        stage="judge",
        agent="JudgeAgent",
        round_num=1,
        status="approved",
        title="Judge evaluation approved",
        summary="Patch satisfies all 5 deterministic requirements.",
        details={
            "tests_run": 22,
            "tests_passed": 22,
            "tests_failed": 0,
            "tests_skipped": 0,
            "validated": True,
            "validation_requirements": {
                "patch_applied": True,
                "unit_tests": True,
                "targeted_semgrep_validation": True,
                "attacker_retest": True,
                "sandbox_cleanup": True,
            },
            "judge_decision": {
                "decision": "APPROVED",
                "confidence": 0.98,
                "rationale": "Parameterized query eliminates SQL injection cleanly. Semgrep rule and attacker retest both clear.",
            },
            "test_output": "============================= test session starts ==============================\ncollected 22 items\ntests/test_security.py ......................                           [100%]\n============================== 22 passed in 1.12s ==============================",
        },
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="pr_created",
        stage="resolution",
        agent="JudgeAgent",
        round_num=1,
        status="completed",
        title="Security pull request created",
        summary="Published verified security fix to repository.",
        details={"pr_url": "https://github.com/octocat/Hello-World/pull/43"},
    )
    record_execution_event(
        run_id=run_id_sec,
        event_type="final_outcome",
        stage="resolution",
        agent="JudgeAgent",
        round_num=1,
        status="completed",
        title="Security remediation completed",
        summary="All security invariants met and verified.",
    )

    db.close()
    print("Successfully seeded test runs: test_run_running, test_run_functional_completed, test_run_security_completed")


if __name__ == "__main__":
    seed()
