import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from backend.database import SessionLocal, init_db
from backend.main import app
from backend.models import ExecutionEvent, HumanResolution, Incident

client = TestClient(app)


@pytest.fixture(autouse=True)
def setup_db():
    init_db()
    test_ids = ["rep-test-succ-1", "rep-test-esc-2", "rep-test-inc-3"]
    db = SessionLocal()
    try:
        db.query(HumanResolution).filter(HumanResolution.run_id.in_(test_ids)).delete(synchronize_session=False)
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(test_ids)).delete(synchronize_session=False)
        db.query(Incident).filter(Incident.id.in_(test_ids)).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()
    yield
    db = SessionLocal()
    try:
        db.query(HumanResolution).filter(HumanResolution.run_id.in_(test_ids)).delete(synchronize_session=False)
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id.in_(test_ids)).delete(synchronize_session=False)
        db.query(Incident).filter(Incident.id.in_(test_ids)).delete(synchronize_session=False)
        db.commit()
    finally:
        db.close()


def test_list_evaluations_includes_real_phase4_v2_benchmark():
    resp = client.get("/api/reports/evaluations")
    assert resp.status_code == 200
    evals = resp.json()["evaluations"]
    ids = [e["evaluation_id"] for e in evals]
    assert "phase4_v2_1794252378" in ids


def test_benchmark_metrics_match_phase4_v2_calculations():
    resp = client.get("/api/reports/evaluations/phase4_v2_1794252378")
    assert resp.status_code == 200
    data = resp.json()

    assert data["evaluation_id"] == "phase4_v2_1794252378"
    assert data["total_scenarios"] == 11
    assert data["eligible_scenarios"] == 11
    assert data["excluded_scenarios"] == 0

    metrics = {m["key"]: m for m in data["metrics"]}
    assert metrics["autonomous_remediation_yield"]["numerator"] == 10
    assert metrics["autonomous_remediation_yield"]["denominator"] == 11
    assert metrics["autonomous_remediation_yield"]["percentage"] == 90.9

    assert metrics["first_attempt_success_rate"]["numerator"] == 8
    assert metrics["first_attempt_success_rate"]["denominator"] == 11

    assert metrics["retry_recovery_rate"]["numerator"] == 2
    assert metrics["retry_recovery_rate"]["denominator"] == 3

    assert metrics["escalation_rate"]["numerator"] == 1
    assert metrics["escalation_rate"]["denominator"] == 11

    assert metrics["regression_rate"]["numerator"] == 3
    assert metrics["regression_rate"]["denominator"] == 11

    assert data["breakdown"]["functional"]["scenarios"] == 6
    assert data["breakdown"]["security"]["scenarios"] == 5
    assert data["baseline_comparison"]["available"] is False


def test_filtering_sorting_and_error_codes():
    # Filter by suite=security & escalation=escalated
    resp = client.get("/api/reports/evaluations/phase4_v2_1794252378?type=security&escalation=escalated&sort=attempts&dir=desc")
    assert resp.status_code == 200
    items = resp.json()["incidents"]
    assert all(i["suite"] == "security" and i["escalation_status"] == "escalated" for i in items)

    # Invalid evaluation ID -> 422
    assert client.get("/api/reports/evaluations/bad!eval!id").status_code == 422
    # Invalid filter -> 422
    assert client.get("/api/reports/evaluations/phase4_v2_1794252378?eligibility=invalid").status_code == 422
    # Unknown evaluation ID -> 404
    assert client.get("/api/reports/evaluations/nonexistent_eval_999").status_code == 404


def test_operational_aggregate_and_manual_resolution_separation():
    """Manually resolved escalations must NOT be counted as autonomous successes."""
    db = SessionLocal()
    try:
        db.add(Incident(
            id="rep-test-succ-1", repo="octocat/Hello-World", commit_sha="111", branch="main",
            pipeline="functional", final_outcome="pr_opened", attempts_made=1,
        ))
        db.add(Incident(
            id="rep-test-esc-2", repo="octocat/Hello-World", commit_sha="222", branch="main",
            pipeline="security", final_outcome="security_escalated", attempts_made=3,
        ))
        db.add(HumanResolution(
            run_id="rep-test-esc-2", note="Manually fixed", idempotency_key=str(uuid.uuid4()),
        ))
        db.add(Incident(
            id="rep-test-inc-3", repo="octocat/Hello-World", commit_sha="333", branch="main",
            pipeline="functional", final_outcome="pending", attempts_made=0,
        ))
        db.commit()
    finally:
        db.close()

    resp = client.get("/api/reports/evaluations/operational_runs")
    assert resp.status_code == 200
    data = resp.json()
    inc_map = {i["id"]: i for i in data["incidents"]}

    assert inc_map["rep-test-succ-1"]["outcome_classification"] == "autonomous_success"
    assert inc_map["rep-test-esc-2"]["outcome_classification"] == "escalated"
    assert inc_map["rep-test-esc-2"]["human_resolution_status"] == "resolved"
    assert inc_map["rep-test-inc-3"]["eligibility"] == "excluded"

    # Empty eligible scope PDF export returns 422
    r_pdf_empty = client.get("/api/reports/evaluations/run:rep-test-inc-3/pdf")
    assert r_pdf_empty.status_code == 422


def test_pdf_export_generates_valid_pdf():
    resp = client.get("/api/reports/evaluations/phase4_v2_1794252378/pdf")
    assert resp.status_code == 200
    assert resp.headers["content-type"] == "application/pdf"
    assert "phase4_v2_1794252378" in resp.headers.get("content-disposition", "")
    assert resp.content.startswith(b"%PDF-")
    assert len(resp.content) > 10000

