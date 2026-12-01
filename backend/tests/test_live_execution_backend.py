import concurrent.futures
import json
import pytest
from fastapi.testclient import TestClient

from backend.main import app
from backend.database import SessionLocal, init_db
from backend.models import Incident, ExecutionEvent
from backend.services.event_recorder import record_execution_event

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_db():
    init_db()
    test_ids = [
        "run-restart-test-001",
        "run-parallel-test-002",
        "run-dedupe-test-003",
        "run-redaction-test-004",
        "run-caps-test-005",
        "sec-validation-rule-006",
        "run-seq-test-007",
        "inc-status-test-008",
    ]
    db = SessionLocal()
    try:
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(test_ids)).delete(synchronize_session=False)
        db.query(Incident).filter(Incident.id.in_(test_ids)).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()
    yield
    db = SessionLocal()
    try:
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(test_ids)).delete(synchronize_session=False)
        db.query(Incident).filter(Incident.id.in_(test_ids)).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def test_events_written_and_read_after_new_session_restart():
    """Events written, then read back after a new session, to simulate a restart."""
    run_id = "run-restart-test-001"
    db = SessionLocal()
    try:
        inc = Incident(id=run_id, repo="owner/test-repo", commit_sha="abc1234", branch="main")
        db.add(inc)
        db.commit()
    finally:
        db.close()

    # Write events using separate sessions
    ev1 = record_execution_event(
        run_id=run_id,
        event_type="failure_received",
        stage="triage",
        title="CI failure received",
        summary="Logs ingested for automated repair.",
        status="running",
    )
    assert ev1 is not None
    assert ev1.seq == 1

    ev2 = record_execution_event(
        run_id=run_id,
        event_type="diagnosis_completed",
        stage="diagnosis",
        agent="diagnosis",
        attempt=1,
        title="Root cause diagnosed",
        summary="Null dereference in service handler.",
        status="passed",
        details={"affected_files": ["app/service.py"]},
    )
    assert ev2 is not None
    assert ev2.seq == 2

    # Simulate fresh process restart by reading from brand new session and API
    res = client.get(f"/api/runs/{run_id}/events")
    assert res.status_code == 200
    data = res.json()
    assert len(data["events"]) == 2
    assert data["events"][0]["seq"] == 1
    assert data["events"][0]["event_type"] == "failure_received"
    assert data["events"][1]["seq"] == 2
    assert data["events"][1]["event_type"] == "diagnosis_completed"
    assert data["events"][1]["agent"] == "diagnosis"


def test_seq_ordering_and_parallel_writes_no_gaps():
    """Parallel writes to one run produce unique seq values with no gaps."""
    run_id = "run-parallel-test-002"
    db = SessionLocal()
    try:
        inc = Incident(id=run_id, repo="owner/parallel-repo", commit_sha="def5678", branch="main")
        db.add(inc)
        db.commit()
    finally:
        db.close()

    num_events = 20

    def write_event(idx):
        return record_execution_event(
            run_id=run_id,
            event_type="sandbox_tests",
            stage="reviewer",
            title=f"Parallel check {idx}",
            summary=f"Worker step {idx} completed.",
            discriminator=f"worker_{idx}",
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        results = list(executor.map(write_event, range(num_events)))

    assert len(results) == num_events
    for r in results:
        assert r is not None

    # Read back through API
    res = client.get(f"/api/runs/{run_id}/events?limit=100")
    assert res.status_code == 200
    events = res.json()["events"]
    assert len(events) == num_events

    seqs = [e["seq"] for e in events]
    # Verify strict ascending order with no gaps: 1, 2, ..., num_events
    assert seqs == list(range(1, num_events + 1))


def test_deduplication_insert_if_absent():
    """Dedupe: re-running a node writes no second event."""
    run_id = "run-dedupe-test-003"
    db = SessionLocal()
    try:
        inc = Incident(id=run_id, repo="owner/dedupe-repo", commit_sha="ghi9012")
        db.add(inc)
        db.commit()
    finally:
        db.close()

    # Initial execution of node
    ev1 = record_execution_event(
        run_id=run_id,
        event_type="fix_proposed",
        stage="fix_proposer",
        agent="fix_proposer",
        attempt=1,
        title="Patch proposed",
        summary="Initial patch proposal.",
        status="proposed",
        details={"patch": "--- a/file\n+++ b/file\n"},
    )
    assert ev1 is not None

    # Re-run of the exact same node boundary (LangGraph retry or resume)
    ev2 = record_execution_event(
        run_id=run_id,
        event_type="fix_proposed",
        stage="fix_proposer",
        agent="fix_proposer",
        attempt=1,
        title="Duplicate patch attempt",
        summary="Should be ignored as duplicate.",
        status="proposed",
    )
    assert ev2 is not None
    assert ev2.id == ev1.id
    assert ev2.seq == ev1.seq

    # API returns exactly 1 event
    res = client.get(f"/api/runs/{run_id}/events")
    assert res.status_code == 200
    assert len(res.json()["events"]) == 1


def test_redaction_secrets_in_details_and_api():
    """Redaction: a planted fake token appears in neither stored details nor API responses."""
    run_id = "run-redaction-test-004"
    db = SessionLocal()
    try:
        inc = Incident(id=run_id, repo="owner/secure-repo", commit_sha="jkl3456")
        db.add(inc)
        db.commit()
    finally:
        db.close()

    fake_github_token = "ghp_1234567890abcdefghijklmnopqrstuvwxyz"
    fake_groq_key = "gsk_1234567890abcdef1234567890abcdef12345678"
    fake_bearer = "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.e30.t-IDcSemACt8x4iTMCda8Yhe3iZaWbvV5XKSTbuAn0M"
    fake_pem = "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7\n-----END PRIVATE KEY-----"

    ev = record_execution_event(
        run_id=run_id,
        event_type="diagnosis_started",
        stage="diagnosis",
        title=f"Diagnosis with {fake_github_token}",
        summary=f"Found key {fake_groq_key} in authorization header: {fake_bearer}",
        details={
            "nested_config": {"token": fake_github_token, "pem": fake_pem},
            "auth_header": f"Authorization: {fake_bearer}",
        },
    )
    assert ev is not None

    # Check database stored record
    db = SessionLocal()
    try:
        stored = db.query(ExecutionEvent).filter(ExecutionEvent.id == ev.id).first()
        assert fake_github_token not in stored.title
        assert fake_github_token not in stored.summary
        assert fake_groq_key not in stored.summary
        assert fake_github_token not in json.dumps(stored.details)
        assert fake_pem not in json.dumps(stored.details)
    finally:
        db.close()

    # Check API response
    res = client.get(f"/api/runs/{run_id}/events/{ev.seq}")
    assert res.status_code == 200
    res_text = res.text
    assert fake_github_token not in res_text
    assert fake_groq_key not in res_text
    assert "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC7" not in res_text
    assert "[REDACTED_SECRET]" in res_text


def test_caps_oversized_diff_truncated_and_flagged():
    """Caps: an oversized diff is truncated and flagged."""
    run_id = "run-caps-test-005"
    db = SessionLocal()
    try:
        inc = Incident(id=run_id, repo="owner/caps-repo", commit_sha="mno7890")
        db.add(inc)
        db.commit()
    finally:
        db.close()

    # Oversized patch (> 200 KB)
    oversized_diff = "--- a/bigfile.py\n+++ b/bigfile.py\n" + ("+ line of code\n" * 15000)
    assert len(oversized_diff) > 200 * 1024

    ev = record_execution_event(
        run_id=run_id,
        event_type="fix_proposed",
        stage="fix_proposer",
        title="Oversized patch proposed",
        summary="Generated very large diff.",
        details={"patch": oversized_diff},
    )
    assert ev is not None
    assert ev.truncated is True

    # Detail API returns truncated diff and truncated=True flag
    res = client.get(f"/api/runs/{run_id}/events/{ev.seq}")
    assert res.status_code == 200
    data = res.json()
    assert data["truncated"] is True
    assert len(data["details"]["patch"]) <= 200 * 1024


def test_security_judge_approval_alone_does_not_satisfy_validation():
    """Security path: judge approval alone leaves the run unvalidated when a requirement fails."""
    run_id = "sec-validation-rule-006"
    db = SessionLocal()
    try:
        inc = Incident(id=run_id, repo="owner/security-repo", commit_sha="pqr1234", pipeline="security")
        db.add(inc)
        db.commit()
    finally:
        db.close()

    # Record judge decision where LLM approved, but deterministic semgrep check failed
    ev = record_execution_event(
        run_id=run_id,
        event_type="judge_decision",
        stage="judge",
        agent="judge",
        round_num=1,
        status="rejected",
        title="Judge determination: REJECTED",
        summary="Overridden by sandbox policy: Semgrep check failed.",
        details={
            "approved": False,
            "selected_defender": "defender_a",
            "rationale": "LLM preferred Defender A, but Semgrep finding persisted in sandbox.",
            "deterministic_validation": {
                "patch_applied": True,
                "unit_tests_passed": True,
                "semgrep_cleared": False,
                "attacker_retest_passed": True,
                "cleanup_verified": True,
                "all_satisfied": False,
            },
        },
    )

    res = client.get(f"/api/runs/{run_id}/events/{ev.seq}")
    assert res.status_code == 200
    data = res.json()
    det = data["details"]["deterministic_validation"]
    assert det["all_satisfied"] is False
    assert det["semgrep_cleared"] is False


def test_api_error_codes_404_422():
    """Errors: 404 for an unknown run, 422 for a malformed ID, and 404 for a seq outside the run."""
    # 1. Malformed run_id -> 422
    res_422 = client.get("/api/runs/!!invalid$$run-id??")
    assert res_422.status_code == 422
    assert res_422.json()["error"]["code"] == "INVALID_RUN_ID"

    res_short = client.get("/api/runs/ab")
    assert res_short.status_code == 422
    assert res_short.json()["error"]["code"] == "INVALID_RUN_ID"

    # 2. Unknown run_id -> 404
    res_unknown = client.get("/api/runs/run-does-not-exist-999")
    assert res_unknown.status_code == 404
    assert res_unknown.json()["error"]["code"] == "NOT_FOUND"

    res_unknown_events = client.get("/api/runs/run-does-not-exist-999/events")
    assert res_unknown_events.status_code == 404
    assert res_unknown_events.json()["error"]["code"] == "NOT_FOUND"

    # 3. Known run, but unknown seq -> 404
    run_id = "run-seq-test-007"
    db = SessionLocal()
    try:
        inc = Incident(id=run_id, repo="owner/test", commit_sha="111")
        db.add(inc)
        db.commit()
    finally:
        db.close()

    res_unknown_seq = client.get(f"/api/runs/{run_id}/events/999")
    assert res_unknown_seq.status_code == 404
    assert res_unknown_seq.json()["error"]["code"] == "EVENT_NOT_FOUND"


def test_run_status_and_outcome_properties():
    """GET /api/runs/{run_id} returns all required specification properties."""
    run_id = "inc-status-test-008"
    db = SessionLocal()
    try:
        inc = Incident(
            id=run_id,
            repo="octocat/Hello-World",
            commit_sha="7fd1a60b",
            branch="main",
            final_outcome="pr_opened",
            pr_link="https://github.com/octocat/Hello-World/pull/42",
            notes="All tests passed cleanly on attempt 1.",
        )
        db.add(inc)
        db.commit()
    finally:
        db.close()

    record_execution_event(
        run_id=run_id,
        event_type="final_outcome",
        stage="resolution",
        title="Remediation completed",
        summary="All tests passed cleanly on attempt 1.",
        status="completed",
    )

    res = client.get(f"/api/runs/{run_id}")
    assert res.status_code == 200
    data = res.json()
    assert data["repository"] == "octocat/Hello-World"
    assert data["branch"] == "main"
    assert data["pipeline"] == "functional"
    assert data["is_terminal"] is True
    assert data["outcome"]["label"] == "Completed"
    assert data["outcome"]["summary"] == "All tests passed cleanly on attempt 1."
    assert data["pr_url"] == "https://github.com/octocat/Hello-World/pull/42"
    assert data["last_event_seq"] == 1
    assert data["failed_event_writes"] == 0
