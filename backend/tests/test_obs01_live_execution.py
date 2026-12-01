import uuid
from unittest.mock import patch

from backend.agents.diagnosis import preprocess_ci_log
from backend.agents.reviewer import reviewer_agent
from backend.database import SessionLocal
from backend.main import run_agent_workflow_background
from backend.models import ExecutionEvent, Incident


def test_preprocess_ci_log_detects_github_actions_error_and_caps_chars():
    boilerplate = "\n".join(f"2026-11-26T19:11:43Z line {i} git setup" for i in range(400))
    raw_logs = (
        boilerplate
        + "\n2026-11-26T19:11:45Z ##[error]The version '3.9' with architecture 'x64' was not found for Ubuntu 26.04.\n"
        + "Post job cleanup.\n"
    )
    cleaned = preprocess_ci_log(raw_logs)
    assert "##[error]The version '3.9'" in cleaned
    assert len(cleaned) <= 8000


def test_run_agent_workflow_background_records_run_failed_event_on_crash():
    run_id = f"inc-crash-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(
            Incident(
                id=run_id,
                repo="test-owner/crash-repo",
                commit_sha="deadbeef",
                branch="main",
                run_id=run_id,
                raw_logs="error",
                final_outcome="pending",
            )
        )
        db.commit()
    finally:
        db.close()

    initial_state = {
        "incident_id": run_id,
        "repo": "test-owner/crash-repo",
        "commit_sha": "deadbeef",
        "branch": "main",
        "run_id": run_id,
        "raw_logs": "error",
    }

    with patch("backend.main.aegis_graph.invoke", side_effect=RuntimeError("Error code: 413 - Request too large")):
        run_agent_workflow_background(initial_state)

    db = SessionLocal()
    try:
        inc = db.query(Incident).filter(Incident.id == run_id).first()
        assert inc is not None
        assert inc.final_outcome == "error"

        events = (
            db.query(ExecutionEvent)
            .filter(ExecutionEvent.run_id == run_id)
            .order_by(ExecutionEvent.seq)
            .all()
        )
        assert len(events) == 1
        assert events[0].event_type == "run_failed"
        assert events[0].status == "failed"
        assert "413" in (events[0].error or "")

        db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id).delete()
        db.query(Incident).filter(Incident.id == run_id).delete()
        db.commit()
    finally:
        db.close()


def test_reviewer_agent_handles_guardrail_failure_without_unbound_local():
    run_id = f"inc-guard-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(
            Incident(
                id=run_id,
                repo="test-owner/guard-repo",
                commit_sha="deadbeef",
                branch="main",
                run_id=run_id,
                raw_logs="error",
                final_outcome="pending",
            )
        )
        db.commit()
    finally:
        db.close()

    state = {
        "incident_id": run_id,
        "run_id": run_id,
        "repo": "test-owner/guard-repo",
        "branch": "main",
        "current_patch": "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n",
        "guardrail_passed": False,
        "guardrail_error": "Protected workflow path",
        "current_attempt": 1,
        "max_attempts": 3,
        "patch_history": [],
        "diagnosis_category": "configuration_error",
        "evidence": "Python 3.9 unavailable",
        "affected_files": [".github/workflows/ci.yml"],
    }

    with patch("backend.memory.rejection_memory.RejectionMemory.store_rejected_patch"):
        out = reviewer_agent(state)

    assert out["test_passed"] is False
    assert "Guardrail Failure" in out["test_output"]
    assert "Guardrail Failure" in out["retry_feedback"]["failure_reason"]

    db = SessionLocal()
    try:
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id).delete()
        db.query(Incident).filter(Incident.id == run_id).delete()
        db.commit()
    finally:
        db.close()

