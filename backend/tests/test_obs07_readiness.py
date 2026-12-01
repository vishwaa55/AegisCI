import os
import shutil
import tempfile
import uuid
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.database import DATABASE_URL, SessionLocal
from backend.main import app
from backend.models import Incident
from backend.security.attacker_retest import execute_attacker_retest
from backend.services.escalation_service import list_escalations
from backend.services.report_service import get_evaluation_report


def test_pytest_uses_isolated_database_not_operational_aegis_db():
    assert "aegis_pytest_db_" in DATABASE_URL


def test_path_traversal_retest_detects_unpatched_and_passes_patched():
    ws = tempfile.mkdtemp(prefix="aegis_retest_obs07_")
    try:
        svc_dir = os.path.join(ws, "app", "services")
        os.makedirs(svc_dir, exist_ok=True)
        target = os.path.join(svc_dir, "export_service.py")

        # 1. Vulnerable implementation
        with open(target, "w", encoding="utf-8") as f:
            f.write(
                "import os\n"
                "EXPORT_DIR = './exports'\n"
                "def read_exported_file(filename: str) -> str:\n"
                "    with open(os.path.join(EXPORT_DIR, filename), 'r', encoding='utf-8') as fh:\n"
                "        return fh.read()\n"
            )
        res_vuln = execute_attacker_retest(ws, "path_traversal", "app/services/export_service.py")
        assert res_vuln.scenario_executed is True
        assert res_vuln.status == "FAIL"
        assert res_vuln.exploit_succeeded is True

        # 2. Properly patched implementation (blocks traversal, allows legit file)
        with open(target, "w", encoding="utf-8") as f:
            f.write(
                "import os\n"
                "EXPORT_DIR = './exports'\n"
                "def read_exported_file(filename: str) -> str:\n"
                "    base = os.path.realpath(EXPORT_DIR)\n"
                "    full = os.path.realpath(os.path.join(base, filename))\n"
                "    if os.path.commonpath([base, full]) != base:\n"
                "        raise ValueError('Path traversal rejected')\n"
                "    with open(full, 'r', encoding='utf-8') as fh:\n"
                "        return fh.read()\n"
            )
        res_fixed = execute_attacker_retest(ws, "path_traversal", "app/services/export_service.py")
        assert res_fixed.scenario_executed is True
        assert res_fixed.status == "PASS"
        assert res_fixed.exploit_succeeded is False

        # 3. Unsupported scenario returns NOT_IMPLEMENTED
        res_unk = execute_attacker_retest(ws, "unknown_vuln_type", "app/services/export_service.py")
        assert res_unk.status == "NOT_IMPLEMENTED"
    finally:
        shutil.rmtree(ws, ignore_errors=True)


def test_provenance_filtering_excludes_synthetic_and_preserves_genuine_and_concurrent_runs(monkeypatch):
    client = TestClient(app)
    db = SessionLocal()
    synth_id = f"inc-synth-{uuid.uuid4().hex[:8]}"
    gen_a = f"sec-gena-{uuid.uuid4().hex[:8]}"
    gen_b = f"inc-genb-{uuid.uuid4().hex[:8]}"
    try:
        db.add(
            Incident(
                id=synth_id,
                repo="test-owner/synthetic-fixture",
                branch="main",
                commit_sha="111",
                run_id=synth_id,
                raw_logs="fixture",
                final_outcome="escalated",
                pipeline="functional",
                origin="test_fixture",
            )
        )
        db.add(
            Incident(
                id=gen_a,
                repo="repo-alpha/service-one",
                branch="main",
                commit_sha="aaa11111",
                run_id=gen_a,
                raw_logs="scan",
                final_outcome="running",
                pipeline="security",
                origin="dashboard_run",
            )
        )
        db.add(
            Incident(
                id=gen_b,
                repo="repo-beta/service-two",
                branch="develop",
                commit_sha="bbb22222",
                run_id=gen_b,
                raw_logs="ci fail",
                final_outcome="processing",
                pipeline="functional",
                origin="dashboard_run",
            )
        )
        db.commit()

        # Synthetic excluded, concurrent genuine runs both visible
        runs = client.get("/api/runs?limit=50").json()["items"]
        ids = {r["run_id"] for r in runs}
        assert synth_id not in ids
        assert gen_a in ids
        assert gen_b in ids

        row_a = next(r for r in runs if r["run_id"] == gen_a)
        row_b = next(r for r in runs if r["run_id"] == gen_b)
        assert row_a["repository"] == "repo-alpha/service-one"
        assert row_b["repository"] == "repo-beta/service-two"
        assert row_a["created_at"].endswith("Z")

        # Synthetic excluded from escalations and operational report
        escs = list_escalations(db, limit=100)["items"]
        assert not any(e["incident_id"] == synth_id for e in escs)

        rep = get_evaluation_report(db, "operational_runs")
        if rep:
            assert not any(i["run_id"] == synth_id for i in rep["incidents"])
    finally:
        db.query(Incident).filter(Incident.id.in_([synth_id, gen_a, gen_b])).delete(synchronize_session=False)
        db.commit()
        db.close()
