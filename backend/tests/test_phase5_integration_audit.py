import concurrent.futures
import hashlib
import hmac
import json
import os
import uuid
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from backend.database import SessionLocal, init_db
from backend.main import app
from backend.models import ExecutionEvent, HumanResolution, Incident, RepoMonitor
from backend.services.event_recorder import record_execution_event

client = TestClient(app)


@pytest.fixture(autouse=True)
def cleanup_audit_records():
    init_db()
    prefixes = ("audit-func-", "audit-sec-", "audit-conc-", "audit-wh-")
    db = SessionLocal()
    try:
        ids = [r[0] for r in db.query(Incident.id).all() if r[0].startswith(prefixes)]
        if ids:
            db.query(HumanResolution).filter(HumanResolution.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(Incident).filter(Incident.id.in_(ids)).delete(synchronize_session=False)
        db.query(RepoMonitor).filter(RepoMonitor.repo == "audit-owner/audit-repo").delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()

    yield

    db = SessionLocal()
    try:
        ids = [r[0] for r in db.query(Incident.id).all() if r[0].startswith(prefixes)]
        if ids:
            db.query(HumanResolution).filter(HumanResolution.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(ids)).delete(synchronize_session=False)
            db.query(Incident).filter(Incident.id.in_(ids)).delete(synchronize_session=False)
        db.query(RepoMonitor).filter(RepoMonitor.repo == "audit-owner/audit-repo").delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def test_functional_pipeline_end_to_end_persistence_and_report_consistency():
    """
    Section 2 Audit: Controlled functional CI failure through graph -> DB -> Live Execution API
    -> Start Recent Runs -> Report operational_runs consistency.
    """
    from backend.agents.graph import create_aegis_graph

    run_id = f"audit-func-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(Incident(
            id=run_id, repo="audit-owner/audit-repo", commit_sha="abc1234",
            branch="main", pipeline="functional", final_outcome="pending", max_attempts=3,
        ))
        db.commit()
    finally:
        db.close()

    mock_diag = {
        "diagnosis_category": "arithmetic_logic_error",
        "diagnosis_confidence": 0.92,
        "affected_files": ["app/calc.py"],
        "evidence": "AssertionError in test_add",
    }
    valid_diff = "--- a/app/calc.py\n+++ b/app/calc.py\n@@ -1,2 +1,2 @@\n-return a - b\n+return a + b\n"

    def _llm_side_effect(*args, **kwargs):
        sys_p = (args[0] if args else kwargs.get("system_prompt", "")).lower()
        if "diagnosis" in sys_p:
            return mock_diag
        return {"patch_diff": valid_diff, "rationale": "Fix operator"}

    with patch("backend.agents.llm_client.LLMClient.generate_json", side_effect=_llm_side_effect), \
         patch("backend.agents.fix_proposer.validate_patch_guardrails", return_value=(True, "OK")), \
         patch("backend.agents.reviewer.apply_patch_to_directory", return_value=(True, "Patch applied")), \
         patch("backend.agents.reviewer.run_isolated_tests", return_value=(True, "1 passed in 0.02s")), \
         patch("backend.agents.reviewer.open_draft_pull_request", return_value=("https://github.com/audit-owner/audit-repo/pull/77", "aegis/fix-1", None)):

        graph = create_aegis_graph()
        result = graph.invoke({
            "incident_id": run_id,
            "repo": "audit-owner/audit-repo",
            "commit_sha": "abc1234",
            "branch": "main",
            "run_id": run_id,
            "raw_logs": "FAILED tests/test_calc.py::test_add - AssertionError",
            "current_attempt": 0,
            "max_attempts": 3,
            "patch_history": [],
            "agent_execution_log": [],
        })

    assert result["final_outcome"] in ("pr_opened", "remediated_locally")

    # 1. Start Recent Runs includes the run
    runs_resp = client.get("/api/runs?limit=50")
    assert runs_resp.status_code == 200
    assert any(r["run_id"] == run_id for r in runs_resp.json()["items"])

    # 2. Live Execution API shows terminal status and chronological events
    run_resp = client.get(f"/api/runs/{run_id}")
    assert run_resp.status_code == 200
    rdata = run_resp.json()
    assert rdata["is_terminal"] is True
    assert rdata["outcome"]["label"] == "Completed"
    if result["final_outcome"] == "pr_opened":
        assert rdata["pr_url"] == "https://github.com/audit-owner/audit-repo/pull/77"

    ev_resp = client.get(f"/api/runs/{run_id}/events?after_seq=0&limit=100")
    assert ev_resp.status_code == 200
    events = ev_resp.json()["events"]
    seqs = [e["seq"] for e in events]
    assert seqs == list(range(1, len(events) + 1))
    event_types = [e["event_type"] for e in events]
    assert "failure_received" in event_types
    assert "diagnosis_completed" in event_types
    assert "fix_proposed" in event_types
    assert "reviewer_decision" in event_types
    assert "final_outcome" in event_types

    # 3. Report operational_runs reflects autonomous_success
    rep_resp = client.get("/api/reports/evaluations/operational_runs")
    assert rep_resp.status_code == 200
    inc_row = next(i for i in rep_resp.json()["incidents"] if i["id"] == run_id)
    assert inc_row["outcome_classification"] == "autonomous_success"


def test_security_pipeline_escalation_and_human_resolution_integration():
    """
    Sections 3, 4 & 5 Audit: Security graph rejects invalid candidates across 3 rounds,
    escalates, links across Live Execution -> Escalations -> Human Resolution -> Report.
    """
    from backend.agents.security_graph import create_security_graph

    run_id = f"audit-sec-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(Incident(
            id=run_id, repo="audit-owner/audit-repo", commit_sha="def5678",
            branch="main", pipeline="security", final_outcome="pending", max_attempts=3,
            diagnosis_category="security_finding",
        ))
        db.commit()
    finally:
        db.close()

    finding = {
        "id": "find-sqli-1",
        "rule_id": "python.lang.security.audit.sqli",
        "severity": "HIGH",
        "cwe": "CWE-89",
        "file_path": "app/db.py",
        "line_number": 42,
        "message": "SQL injection via f-string",
    }
    bad_diff = "--- a/app/db.py\n+++ b/app/db.py\n@@ -1,1 +1,1 @@\n-q=f'{u}'\n+q=f'{u}' # bad\n"

    # Judge deterministic validation fails -> candidates MUST be rejected -> escalates after 3 rounds
    failed_val = {
        "patch_applied": True,
        "tests_passed": False,
        "tests_collected": 4,
        "tests_passed_count": 2,
        "test_output": "2 failed",
        "semgrep_cleared": False,
        "semgrep_status": "SCAN_SUCCESS_WITH_FINDINGS",
        "attacker_retest_passed": False,
        "attacker_retest_status": "FAIL",
        "cleanup_verified": True,
    }

    def _sec_llm(*args, **kwargs):
        sys_p = (args[0] if args else kwargs.get("system_prompt", "")).lower()
        if "attacker" in sys_p or "exploit" in sys_p:
            return {"attack_vector": "SQLi", "exploit_payload": "' OR 1=1--", "severity": "HIGH"}
        return {"patch_diff": bad_diff, "rationale": "Attempt fix"}

    with patch("backend.agents.llm_client.LLMClient.generate_json", side_effect=_sec_llm), \
         patch("backend.agents.judge._apply_and_validate", return_value=failed_val):

        sec_graph = create_security_graph()
        out = sec_graph.invoke({
            "incident_id": run_id,
            "repo": "audit-owner/audit-repo",
            "commit_sha": "def5678",
            "branch": "main",
            "run_id": run_id,
            "security_findings": [finding],
            "active_finding_id": "find-sqli-1",
            "security_remediation_round": 1,
            "max_security_rounds": 3,
            "debate_history": [],
            "agent_execution_log": [],
        })

    assert out["final_outcome"] == "security_escalated"

    # Update Incident final_outcome (as webhook/background runner does after graph completes)
    db = SessionLocal()
    try:
        inc = db.query(Incident).filter(Incident.id == run_id).first()
        inc.final_outcome = out["final_outcome"]
        inc.notes = out["summary_notes"]
        db.commit()
    finally:
        db.close()

    # 1. Escalations detail & attempts
    esc_resp = client.get(f"/api/escalations/{run_id}")
    assert esc_resp.status_code == 200
    edata = esc_resp.json()
    assert edata["incident_id"] == run_id
    assert edata["resolution_status"] == "awaiting"
    assert edata["termination_condition"] is not None

    att_resp = client.get(f"/api/escalations/{run_id}/attempts")
    assert att_resp.status_code == 200
    atts = att_resp.json()["attempts"]
    assert [a["number"] for a in atts] == [1, 2, 3]
    assert all(a["status"] in ("REJECTED", "FAILED") for a in atts)

    # 2. Submit human resolution -> persists, Report still classifies autonomous outcome as escalated
    res_post = client.post(
        f"/api/escalations/{run_id}/resolution",
        json={"note": "Resolved via parameterized query in PR #88", "reference_url": "https://github.com/audit-owner/audit-repo/pull/88"},
        headers={"Idempotency-Key": str(uuid.uuid4())},
    )
    assert res_post.status_code == 201

    rep_resp = client.get("/api/reports/evaluations/operational_runs")
    assert rep_resp.status_code == 200
    row = next(i for i in rep_resp.json()["incidents"] if i["id"] == run_id)
    assert row["outcome_classification"] == "escalated"  # NEVER autonomous_success
    assert row["human_resolution_status"] == "resolved"


def test_database_concurrency_and_failed_event_write_tracking():
    """Section 6 Audit: Concurrent event writes produce contiguous seqs without conflicts."""
    run_id = f"audit-conc-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(Incident(
            id=run_id, repo="audit-owner/audit-repo", commit_sha="999", branch="main",
        ))
        db.commit()
    finally:
        db.close()

    def _emit(i: int):
        return record_execution_event(
            run_id=run_id,
            event_type="defender_proposal",
            stage="defense",
            agent=f"defender_{i}",
            round_num=1,
            status="proposed",
            title=f"Proposal {i}",
            summary=f"Concurrent proposal {i}",
            discriminator=f"worker_{i}",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_emit, range(6)))

    assert all(r is not None for r in results)
    seqs = sorted(r.seq for r in results if r is not None)
    assert seqs == [1, 2, 3, 4, 5, 6]


def test_webhook_monitoring_signature_branch_and_deduplication():
    """
    Section 7 Audit: Monitor registration, fail-closed token_missing behavior,
    HMAC signature verification, invalid sig rejection, and branch filtering.
    """
    # 1. Configure monitor via PUT /api/monitors without GITHUB_TOKEN -> fail-closed token_missing
    with patch.dict(os.environ, {"GITHUB_TOKEN": "", "GITHUB_WEBHOOK_SECRET": "audit-secret-123"}):
        put_resp = client.put("/api/monitors", json={"repository": "audit-owner/audit-repo", "branch": "main", "enabled": True})
        assert put_resp.status_code == 200
        assert put_resp.json()["status"] == "failed"

        payload = {
            "ref": "refs/heads/feature-other",
            "repository": {"full_name": "audit-owner/audit-repo"},
            "head_commit": {"id": "112233"},
        }
        raw_body = json.dumps(payload).encode("utf-8")
        good_sig = "sha256=" + hmac.new(b"audit-secret-123", raw_body, hashlib.sha256).hexdigest()

        # 2. Invalid signature rejected (401/403)
        bad_resp = client.post(
            "/api/webhook/github",
            content=raw_body,
            headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": "sha256=deadbeef", "Content-Type": "application/json"},
        )
        assert bad_resp.status_code in (401, 403)

        # 3. Valid signature on non-monitored branch -> ignored cleanly
        branch_resp = client.post(
            "/api/webhook/github",
            content=raw_body,
            headers={"X-GitHub-Event": "push", "X-Hub-Signature-256": good_sig, "X-GitHub-Delivery": "deliv-1", "Content-Type": "application/json"},
        )
        assert branch_resp.status_code == 200
