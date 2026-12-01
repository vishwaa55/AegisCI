import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.database import SessionLocal
from backend.github.pr_manager import build_remediation_branch_name, deliver_remediation_branch_and_pr
from backend.main import app
from backend.models import ExecutionEvent, Incident
from backend.services.event_recorder import record_execution_event


def _cleanup(run_id: str) -> None:
    db = SessionLocal()
    try:
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id).delete()
        db.query(Incident).filter(Incident.id == run_id).delete()
        db.commit()
    finally:
        db.close()


def test_branch_naming_separates_functional_and_security():
    assert build_remediation_branch_name("inc-1234", "functional") == "aegisci/inc-1234-functional"
    assert build_remediation_branch_name("sec-5678", "security") == "aegisci/sec-5678-security"


def test_deliver_pr_handles_divergence_and_permission_denied():
    class _DivResp:
        status_code = 200
        def json(self):
            return {"commit": {"sha": "newhead99999999"}}

    with patch("backend.github.pr_manager.requests.get", return_value=_DivResp()):
        div = deliver_remediation_branch_and_pr(
            repo_name="acme/app",
            run_id="sec-div1",
            pipeline="security",
            title="Fix",
            description="Desc",
            patch_diff="--- a/a.py\n+++ b/a.py\n",
            base_branch="main",
            base_commit_sha="oldhead11111111",
            token="ghp_test",
        )
    assert div["status"] == "diverged"
    assert div["pr_url"] is None

    no_tok = deliver_remediation_branch_and_pr(
        repo_name="acme/app",
        run_id="sec-notok",
        pipeline="security",
        title="Fix",
        description="Desc",
        patch_diff="--- a/a.py\n+++ b/a.py\n",
        base_branch="main",
        token="",
    )
    assert no_tok["status"] == "permission_denied"
    assert no_tok["pr_url"] is None


def test_individual_run_report_and_idempotent_pull_request_endpoint():
    client = TestClient(app)
    run_id = f"sec-rep-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(
            Incident(
                id=run_id,
                repo="vishwaa55/Testapp1",
                branch="main",
                commit_sha="0b883f9aa089316789d2f9b00b4b5e9925bc1b02",
                run_id=run_id,
                raw_logs="scan",
                final_outcome="security_remediated_locally",
                pipeline="security",
                origin="dashboard_run",
                patch_diff="--- a/app/services/export_service.py\n+++ b/app/services/export_service.py\n@@ -1,1 +1,1 @@\n-old\n+new\n",
                pr_branch=f"aegisci/{run_id}-security",
                pr_status="ready",
            )
        )
        db.commit()
    finally:
        db.close()

    record_execution_event(
        run_id=run_id,
        event_type="finding_parsed",
        stage="scan",
        agent="semgrep",
        status="passed",
        title="Static finding",
        summary="CWE-22 in export_service.py",
        details={"rule_id": "path-traversal", "severity": "WARNING", "file_path": "app/services/export_service.py", "start_line": 17},
    )
    record_execution_event(
        run_id=run_id,
        event_type="attacker_retest",
        stage="judge",
        agent="judge",
        round_num=1,
        status="passed",
        title="Attacker retest passed",
        summary="Blocked traversal",
        details={"status": "PASS"},
    )

    try:
        rep = client.get(f"/api/runs/{run_id}/report")
        assert rep.status_code == 200
        data = rep.json()
        assert data["remediation_branch"] == f"aegisci/{run_id}-security"
        assert data["pull_request"]["can_create"] is True
        assert data["validation"]["attacker_retest"] == "passed"
        assert "-old" in data["patch_diff"]

        with patch(
            "backend.github.pr_manager.deliver_remediation_branch_and_pr",
            return_value={
                "status": "created",
                "remediation_branch": f"aegisci/{run_id}-security",
                "pr_url": "https://github.com/vishwaa55/Testapp1/pull/42",
                "pr_number": 42,
                "pr_state": "open",
                "message": "Draft PR #42 created.",
            },
        ):
            pr1 = client.post(f"/api/runs/{run_id}/pull-request")
            assert pr1.status_code == 201
            assert pr1.json()["pr_number"] == 42

        # Second call is idempotent without calling deliver_remediation_branch_and_pr again
        pr2 = client.post(f"/api/runs/{run_id}/pull-request")
        assert pr2.status_code == 200
        assert pr2.json()["pr_url"] == "https://github.com/vishwaa55/Testapp1/pull/42"
    finally:
        _cleanup(run_id)


def test_pull_request_endpoint_rejects_run_without_validated_patch():
    client = TestClient(app)
    run_id = f"sec-nopatch-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(
            Incident(
                id=run_id,
                repo="vishwaa55/Testapp1",
                branch="main",
                commit_sha="0b883f9a",
                run_id=run_id,
                raw_logs="scan",
                final_outcome="security_escalated",
                pipeline="security",
                origin="dashboard_run",
            )
        )
        db.commit()
    finally:
        db.close()

    try:
        resp = client.post(f"/api/runs/{run_id}/pull-request")
        assert resp.status_code == 422
        assert resp.json()["error"]["code"] == "NO_VALIDATED_PATCH"
    finally:
        _cleanup(run_id)
