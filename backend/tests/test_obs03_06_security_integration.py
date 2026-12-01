import os
import shutil
import tempfile
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.database import SessionLocal
from backend.main import app, run_security_workflow_background
from backend.models import ExecutionEvent, HumanResolution, Incident
from backend.services.escalation_service import list_escalations, validate_and_create_resolution
from backend.services.report_service import get_evaluation_report
from backend.services.security_scanner import run_semgrep_scan


def _cleanup_run(run_id: str) -> None:
    db = SessionLocal()
    try:
        db.query(HumanResolution).filter(HumanResolution.run_id == run_id).delete()
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id).delete()
        db.query(Incident).filter(Incident.id == run_id).delete()
        db.commit()
    finally:
        db.close()


def test_run_semgrep_scan_real_findings_and_clean_scan():
    ws_vuln = tempfile.mkdtemp(prefix="aegis_test_vuln_")
    ws_clean = tempfile.mkdtemp(prefix="aegis_test_clean_")
    try:
        # Real vulnerable SQLi pattern matching phase4_rules.yaml
        with open(os.path.join(ws_vuln, "app.py"), "w", encoding="utf-8") as f:
            f.write(
                "def get_user(cursor, username):\n"
                "    cursor.execute(f\"SELECT * FROM users WHERE name = '{username}'\")\n"
                "def get_item(cursor, item_id):\n"
                "    cursor.execute(f\"SELECT * FROM items WHERE id = '{item_id}'\")\n"
            )
        with open(os.path.join(ws_clean, "safe.py"), "w", encoding="utf-8") as f:
            f.write("def add(a: int, b: int) -> int:\n    return a + b\n")

        res_vuln = run_semgrep_scan(ws_vuln)
        assert res_vuln["status"] == "FINDINGS_DETECTED"
        assert len(res_vuln["findings"]) >= 2
        f0 = res_vuln["findings"][0]
        assert f0["rule_id"]
        assert f0["file_path"] == "app.py"
        assert f0["start_line"] >= 1

        res_clean = run_semgrep_scan(ws_clean)
        assert res_clean["status"] == "CLEAN_SCAN"
        assert res_clean["findings"] == []
    finally:
        shutil.rmtree(ws_vuln, ignore_errors=True)
        shutil.rmtree(ws_clean, ignore_errors=True)


def test_run_semgrep_scan_malformed_json_and_missing_scanner():
    ws = tempfile.mkdtemp(prefix="aegis_test_err_")
    try:
        with patch("backend.services.security_scanner._find_semgrep_executable", return_value=None):
            res_missing = run_semgrep_scan(ws)
        assert res_missing["status"] == "SCANNER_NOT_AVAILABLE"

        class _FakeProc:
            returncode = 0
            stdout = "{not valid json"
            stderr = ""

        with patch("backend.services.security_scanner._find_semgrep_executable", return_value="semgrep"), patch(
            "backend.services.security_scanner.subprocess.run", return_value=_FakeProc()
        ):
            res_bad = run_semgrep_scan(ws)
        assert res_bad["status"] == "SCAN_INVALID_OUTPUT"
    finally:
        shutil.rmtree(ws, ignore_errors=True)


def test_post_api_runs_security_skips_ci_intake_and_persists_security_pipeline(monkeypatch):
    client = TestClient(app)
    unique_repo = f"sec-test-owner/sec-repo-{uuid.uuid4().hex[:8]}"

    def _fail_if_called(*args, **kwargs):
        raise AssertionError("Functional CI intake must not be called for security runs")

    monkeypatch.setenv("AEGIS_REQUIRE_CI_EVIDENCE", "true")
    monkeypatch.setattr("backend.services.github_ci_intake.fetch_github_actions_failure", _fail_if_called)
    monkeypatch.setattr("backend.services.security_scanner.resolve_branch_commit_sha", lambda r, b: "deadbeef1234")
    monkeypatch.setattr("backend.main.run_security_workflow_background", lambda *args, **kwargs: None)

    resp = client.post(
        "/api/runs",
        json={
            "repository": f"https://github.com/{unique_repo}",
            "branch": "main",
            "pipeline": "security",
        },
    )
    assert resp.status_code == 202
    run_id = resp.json()["run_id"]
    try:
        detail = client.get(f"/api/runs/{run_id}")
        assert detail.status_code == 200
        assert detail.json()["pipeline"] == "security"

        runs_list = client.get("/api/runs?limit=10").json()["items"]
        matched = next(x for x in runs_list if x["run_id"] == run_id)
        assert matched["run_type"] == "security"
    finally:
        _cleanup_run(run_id)


def test_security_worker_clean_scan_and_scanner_failure_do_not_enter_graph():
    run_clean = f"sec-clean-{uuid.uuid4().hex[:8]}"
    run_err = f"sec-err-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        for rid in (run_clean, run_err):
            db.add(
                Incident(
                    id=rid,
                    repo="test-owner/ext-repo",
                    commit_sha="head",
                    branch="main",
                    run_id=rid,
                    raw_logs="Security scan",
                    final_outcome="pending",
                    pipeline="security",
                )
            )
        db.commit()
    finally:
        db.close()

    try:
        ws = tempfile.mkdtemp(prefix="aegis_ws_")
        try:
            with patch(
                "backend.services.security_scanner.checkout_repository_snapshot",
                return_value={"workspace_dir": ws, "commit_sha": "abc12345"},
            ), patch(
                "backend.services.security_scanner.run_semgrep_scan",
                return_value={"status": "CLEAN_SCAN", "findings": [], "raw_results_count": 0, "error_message": None},
            ), patch("backend.agents.security_graph.security_graph.invoke", side_effect=AssertionError("Must not invoke graph on clean scan")):
                run_security_workflow_background(
                    {"incident_id": run_clean, "repo": "test-owner/ext-repo", "branch": "main", "commit_sha": "head", "security_findings": []}
                )
        finally:
            shutil.rmtree(ws, ignore_errors=True)

        ws2 = tempfile.mkdtemp(prefix="aegis_ws2_")
        try:
            with patch(
                "backend.services.security_scanner.checkout_repository_snapshot",
                return_value={"workspace_dir": ws2, "commit_sha": "abc12345"},
            ), patch(
                "backend.services.security_scanner.run_semgrep_scan",
                return_value={"status": "SCAN_ERROR", "findings": [], "raw_results_count": 0, "error_message": "Semgrep crashed"},
            ), patch("backend.agents.security_graph.security_graph.invoke", side_effect=AssertionError("Must not invoke graph on scan error")):
                run_security_workflow_background(
                    {"incident_id": run_err, "repo": "test-owner/ext-repo", "branch": "main", "commit_sha": "head", "security_findings": []}
                )
        finally:
            shutil.rmtree(ws2, ignore_errors=True)

        db = SessionLocal()
        try:
            inc_clean = db.query(Incident).filter(Incident.id == run_clean).first()
            assert inc_clean.final_outcome == "clean_scan"
            inc_err = db.query(Incident).filter(Incident.id == run_err).first()
            assert inc_err.final_outcome == "error"
            assert "Semgrep crashed" in (inc_err.notes or "")
        finally:
            db.close()
    finally:
        _cleanup_run(run_clean)
        _cleanup_run(run_err)


def test_security_escalation_visible_in_escalations_and_report_counts():
    run_id = f"sec-esc-{uuid.uuid4().hex[:8]}"
    db = SessionLocal()
    try:
        db.add(
            Incident(
                id=run_id,
                repo="test-owner/esc-sec-repo",
                commit_sha="deadbeef",
                branch="main",
                run_id=run_id,
                raw_logs="Security scan",
                final_outcome="pending",
                pipeline="security",
            )
        )
        db.commit()
    finally:
        db.close()

    try:
        from backend.agents.judge import judge_agent

        out = judge_agent(
            {
                "incident_id": run_id,
                "run_id": run_id,
                "repo": "test-owner/esc-sec-repo",
                "branch": "main",
                "security_findings": [],
                "security_remediation_round": 1,
                "max_security_rounds": 3,
            }
        )
        assert out["final_outcome"] == "security_escalated"

        db = SessionLocal()
        try:
            inc = db.query(Incident).filter(Incident.id == run_id).first()
            assert inc.final_outcome == "security_escalated"

            esc_list = list_escalations(db, limit=100)
            assert any(item["incident_id"] == run_id and item["pipeline"] == "security" for item in esc_list["items"])

            status_code, resolved = validate_and_create_resolution(
                db,
                run_id,
                "Patched manually by security engineer",
                None,
                str(uuid.uuid4()),
            )
            assert status_code in (200, 201)
            db.refresh(inc)
            assert inc.final_outcome == "security_escalated"
            assert resolved["note"] == "Patched manually by security engineer"

            report = get_evaluation_report(db, "operational_runs", type_filter="security")
            assert report["breakdown"]["security"]["escalated"] >= 1
            assert report["escalation_analysis"]["security_escalations"] >= 1
            assert any(s["run_id"] == run_id and s["suite"] == "security" for s in report["incidents"])
        finally:
            db.close()
    finally:
        _cleanup_run(run_id)
