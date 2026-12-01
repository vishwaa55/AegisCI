import uuid
from unittest.mock import patch

from backend.agents.judge import judge_agent
from backend.agents.security_graph import security_graph
from backend.database import SessionLocal
from backend.main import run_security_workflow_background
from backend.models import ExecutionEvent, Incident


def _create_temp_security_incident(run_id: str) -> None:
    db = SessionLocal()
    try:
        db.add(
            Incident(
                id=run_id,
                repo="test-owner/sec-repo",
                commit_sha="deadbeef",
                branch="main",
                run_id=run_id,
                raw_logs="security scan",
                final_outcome="pending",
            )
        )
        db.commit()
    finally:
        db.close()


def _cleanup_run(run_id: str) -> None:
    db = SessionLocal()
    try:
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id).delete()
        db.query(Incident).filter(Incident.id == run_id).delete()
        db.commit()
    finally:
        db.close()


def test_judge_agent_no_finding_escalates_with_events_without_unbound_local():
    """Reproduces sec-0c944d86: empty security_findings must not raise UnboundLocalError in judge_agent."""
    run_id = f"sec-nofind-{uuid.uuid4().hex[:8]}"
    _create_temp_security_incident(run_id)
    try:
        out = judge_agent(
            {
                "incident_id": run_id,
                "run_id": run_id,
                "repo": "test-owner/sec-repo",
                "branch": "main",
                "security_findings": [],
                "security_remediation_round": 1,
                "max_security_rounds": 3,
            }
        )
        assert out["final_outcome"] == "security_escalated"

        db = SessionLocal()
        try:
            events = (
                db.query(ExecutionEvent)
                .filter(ExecutionEvent.run_id == run_id)
                .order_by(ExecutionEvent.seq)
                .all()
            )
            assert [e.event_type for e in events] == ["escalated", "final_outcome"]
            assert events[0].status == "escalated"
            assert events[1].status == "failed"
        finally:
            db.close()
    finally:
        _cleanup_run(run_id)


def test_security_graph_empty_findings_completes_and_records_events():
    """Full security_graph invocation with empty findings records security_run_started -> escalated -> final_outcome."""
    run_id = f"sec-graph-{uuid.uuid4().hex[:8]}"
    _create_temp_security_incident(run_id)
    try:
        final_state = security_graph.invoke(
            {
                "incident_id": run_id,
                "run_id": run_id,
                "repo": "test-owner/sec-repo",
                "commit_sha": "deadbeef",
                "branch": "main",
                "raw_logs": "security scan",
                "cleaned_logs": "",
                "security_findings": [],
                "active_finding_id": None,
                "security_remediation_round": 1,
                "max_security_rounds": 3,
                "debate_history": [],
                "final_outcome": "pending",
            }
        )
        assert final_state["final_outcome"] == "security_escalated"

        db = SessionLocal()
        try:
            events = (
                db.query(ExecutionEvent)
                .filter(ExecutionEvent.run_id == run_id)
                .order_by(ExecutionEvent.seq)
                .all()
            )
            assert [e.event_type for e in events] == [
                "security_run_started",
                "escalated",
                "final_outcome",
            ]
        finally:
            db.close()
    finally:
        _cleanup_run(run_id)


def test_security_worker_records_run_failed_when_graph_crashes_before_events():
    run_id = f"sec-crash-{uuid.uuid4().hex[:8]}"
    _create_temp_security_incident(run_id)
    try:
        with patch(
            "backend.agents.security_graph.security_graph.invoke",
            side_effect=RuntimeError("Sandbox daemon unavailable"),
        ):
            run_security_workflow_background({"incident_id": run_id, "security_findings": [{"id": "f-1"}]})

        db = SessionLocal()
        try:
            inc = db.query(Incident).filter(Incident.id == run_id).first()
            assert inc is not None
            assert inc.final_outcome == "error"
            assert "Sandbox daemon unavailable" in (inc.notes or "")

            events = (
                db.query(ExecutionEvent)
                .filter(ExecutionEvent.run_id == run_id)
                .order_by(ExecutionEvent.seq)
                .all()
            )
            assert len(events) == 1
            assert events[0].event_type == "run_failed"
            assert events[0].status == "failed"
            assert "Sandbox daemon unavailable" in (events[0].error or "")
        finally:
            db.close()
    finally:
        _cleanup_run(run_id)


def test_security_worker_failure_during_agent_node_records_run_failed():
    run_id = f"sec-node-{uuid.uuid4().hex[:8]}"
    _create_temp_security_incident(run_id)
    try:
        with patch(
            "backend.agents.security_graph.defender_a_agent",
            side_effect=ValueError("Defender A unexpected failure"),
        ):
            # Invoke via patched security_graph.invoke simulating attacker ran then node crashed
            def _crash_after_start(state):
                from backend.services.event_recorder import record_execution_event

                record_execution_event(
                    run_id=run_id,
                    event_type="security_run_started",
                    stage="scan",
                    agent="security",
                    title="Security remediation pipeline initiated",
                    summary="Started",
                    status="running",
                )
                raise ValueError("Defender A unexpected failure")

            with patch("backend.agents.security_graph.security_graph.invoke", side_effect=_crash_after_start):
                run_security_workflow_background({"incident_id": run_id, "security_findings": [{"id": "f-1"}]})

        db = SessionLocal()
        try:
            inc = db.query(Incident).filter(Incident.id == run_id).first()
            assert inc is not None
            assert inc.final_outcome == "error"
            assert "Defender A unexpected failure" in (inc.notes or "")

            events = (
                db.query(ExecutionEvent)
                .filter(ExecutionEvent.run_id == run_id)
                .order_by(ExecutionEvent.seq)
                .all()
            )
            assert [e.event_type for e in events] == ["security_run_started", "run_failed"]
            assert events[1].status == "failed"
            assert "Defender A unexpected failure" in (events[1].error or "")
        finally:
            db.close()
    finally:
        _cleanup_run(run_id)


def test_security_worker_preserves_original_exception_if_event_recorder_fails():
    run_id = f"sec-evfail-{uuid.uuid4().hex[:8]}"
    _create_temp_security_incident(run_id)
    try:
        with patch(
            "backend.agents.security_graph.security_graph.invoke",
            side_effect=RuntimeError("Original security pipeline exception"),
        ), patch(
            "backend.services.event_recorder.record_execution_event",
            side_effect=RuntimeError("Event recorder DB failure"),
        ):
            run_security_workflow_background({"incident_id": run_id, "security_findings": [{"id": "f-1"}]})

        db = SessionLocal()
        try:
            inc = db.query(Incident).filter(Incident.id == run_id).first()
            assert inc is not None
            assert inc.final_outcome == "error"
            assert "Original security pipeline exception" in (inc.notes or "")
            assert "Event recorder DB failure" not in (inc.notes or "")
        finally:
            db.close()
    finally:
        _cleanup_run(run_id)


def test_judge_agent_max_rounds_escalation_still_works():
    run_id = f"sec-esc-{uuid.uuid4().hex[:8]}"
    _create_temp_security_incident(run_id)
    finding = {
        "id": "f-1",
        "rule_id": "python.lang.security.audit.exec",
        "severity": "ERROR",
        "file_path": "app.py",
        "start_line": 10,
        "end_line": 10,
        "message": "Dangerous exec",
    }
    fail_validation = {
        "patch_applied": False,
        "tests_passed": False,
        "semgrep_passed": False,
        "attacker_retest_passed": False,
        "regression_detected": True,
    }
    try:
        with patch("backend.agents.judge._apply_and_validate", return_value=fail_validation):
            out = judge_agent(
                {
                    "incident_id": run_id,
                    "run_id": run_id,
                    "repo": "test-owner/sec-repo",
                    "branch": "main",
                    "security_findings": [finding],
                    "active_finding_id": "f-1",
                    "defender_a_proposal": {"strategy_name": "A", "patch_diff": ""},
                    "defender_b_proposal": {"strategy_name": "B", "patch_diff": ""},
                    "security_remediation_round": 3,
                    "max_security_rounds": 3,
                    "debate_history": [],
                }
            )
        assert out["final_outcome"] == "security_escalated"

        db = SessionLocal()
        try:
            events = (
                db.query(ExecutionEvent)
                .filter(ExecutionEvent.run_id == run_id)
                .order_by(ExecutionEvent.seq)
                .all()
            )
            types = [e.event_type for e in events]
            assert "escalated" in types
            assert "final_outcome" in types
        finally:
            db.close()
    finally:
        _cleanup_run(run_id)
