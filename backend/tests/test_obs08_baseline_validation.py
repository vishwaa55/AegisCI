import os
import shutil
import tempfile
import uuid
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from backend.agents.judge import judge_agent
from backend.database import SessionLocal
from backend.main import app
from backend.models import ExecutionEvent, Incident
from backend.sandbox.docker_runner import DockerSandbox
from backend.services.baseline_validation import (
    LEVEL_BLOCKED,
    LEVEL_FAILED,
    LEVEL_FULL_PASSED,
    LEVEL_TARGETED_PASSED,
    OUTCOME_ENVIRONMENT_ERROR,
    OUTCOME_FAIL,
    OUTCOME_NEW_REGRESSION,
    OUTCOME_NOT_RUN,
    OUTCOME_PASS,
    OUTCOME_PRE_EXISTING_FAILURE,
    compare_against_baseline,
    parse_pytest_verbose_results,
    run_baseline_suite,
)


def _cleanup(run_id: str) -> None:
    db = SessionLocal()
    try:
        db.query(ExecutionEvent).filter(ExecutionEvent.run_id == run_id).delete()
        db.query(Incident).filter(Incident.id == run_id).delete()
        db.commit()
    finally:
        db.close()


def test_parse_pytest_verbose_results_classifies_outcomes_and_reasons():
    sample_output = """
============================= test session starts =============================
collected 4 items

tests/test_app.py::test_ok PASSED                                        [ 25%]
tests/test_app.py::test_broken FAILED                                    [ 50%]
tests/test_app.py::test_setup_err ERROR                                  [ 75%]
tests/test_app.py::test_optional SKIPPED                                 [100%]

=========================== short test summary info ===========================
FAILED tests/test_app.py::test_broken - AssertionError: expected 200 got 500
ERROR tests/test_app.py::test_setup_err - RuntimeError: db missing
"""
    parsed = parse_pytest_verbose_results(sample_output)
    assert parsed["tests/test_app.py::test_ok"]["status"] == OUTCOME_PASS
    assert parsed["tests/test_app.py::test_ok"]["failure_reason"] is None

    assert parsed["tests/test_app.py::test_broken"]["status"] == OUTCOME_FAIL
    assert "AssertionError: expected 200 got 500" in (
        parsed["tests/test_app.py::test_broken"]["failure_reason"] or ""
    )

    assert parsed["tests/test_app.py::test_setup_err"]["status"] == OUTCOME_ENVIRONMENT_ERROR
    assert "RuntimeError: db missing" in (
        parsed["tests/test_app.py::test_setup_err"]["failure_reason"] or ""
    )

    assert parsed["tests/test_app.py::test_optional"]["status"] == OUTCOME_NOT_RUN


def test_compare_against_baseline_unestablished_blocks_validation():
    res = compare_against_baseline(
        baseline={"established": False, "tests_collected": 0, "tests_passed_count": 0, "tests_failed_count": 0},
        candidate={"tests_collected": 2, "tests_passed_count": 2, "tests_failed_count": 0, "per_test": {}},
    )
    assert res["validation_level"] == LEVEL_BLOCKED
    assert res["accepted"] is False
    assert res["baseline_established"] is False


def test_compare_against_baseline_targeted_pass_with_pre_existing_failures():
    base_per_test = {
        f"tests/test_legacy.py::test_fail_{i}": {"status": OUTCOME_FAIL, "failure_reason": "legacy"}
        for i in range(20)
    }
    for i in range(4):
        base_per_test[f"tests/test_legacy.py::test_pass_{i}"] = {"status": OUTCOME_PASS, "failure_reason": None}
    base_per_test["tests/test_export_security.py::test_read_exported_file_blocks_path_traversal"] = {
        "status": OUTCOME_FAIL,
        "failure_reason": "traversal succeeded",
    }

    cand_per_test = dict(base_per_test)
    cand_per_test["tests/test_export_security.py::test_read_exported_file_blocks_path_traversal"] = {
        "status": OUTCOME_PASS,
        "failure_reason": None,
    }

    res = compare_against_baseline(
        baseline={
            "established": True,
            "tests_collected": 25,
            "tests_passed_count": 4,
            "tests_failed_count": 21,
            "per_test": base_per_test,
        },
        candidate={
            "tests_collected": 25,
            "tests_passed_count": 5,
            "tests_failed_count": 20,
            "per_test": cand_per_test,
        },
        target_keywords=["export_security", "path_traversal"],
    )
    assert res["validation_level"] == LEVEL_TARGETED_PASSED
    assert res["accepted"] is True
    assert len(res["pre_existing_failures"]) == 20
    assert len(res["new_regressions"]) == 0
    assert len(res["target_tests"]) == 1
    assert res["target_tests"][0]["classification"] == OUTCOME_PASS


def test_compare_against_baseline_rejects_new_regression():
    base_per_test = {
        "tests/test_legacy.py::test_ok": {"status": OUTCOME_PASS, "failure_reason": None},
        "tests/test_export_security.py::test_path_traversal": {"status": OUTCOME_FAIL, "failure_reason": "vuln"},
    }
    cand_per_test = {
        "tests/test_legacy.py::test_ok": {"status": OUTCOME_FAIL, "failure_reason": "broke"},
        "tests/test_export_security.py::test_path_traversal": {"status": OUTCOME_PASS, "failure_reason": None},
    }
    res = compare_against_baseline(
        baseline={"established": True, "tests_collected": 2, "tests_passed_count": 1, "tests_failed_count": 1, "per_test": base_per_test},
        candidate={"tests_collected": 2, "tests_passed_count": 1, "tests_failed_count": 1, "per_test": cand_per_test},
        target_keywords=["export_security", "path_traversal"],
    )
    assert res["validation_level"] == LEVEL_FAILED
    assert res["accepted"] is False
    assert len(res["new_regressions"]) == 1
    assert res["new_regressions"][0]["classification"] == OUTCOME_NEW_REGRESSION


def test_compare_against_baseline_rejects_failing_target_test():
    base_per_test = {
        "tests/test_legacy.py::test_fail": {"status": OUTCOME_FAIL, "failure_reason": "legacy"},
        "tests/test_export_security.py::test_path_traversal": {"status": OUTCOME_FAIL, "failure_reason": "vuln"},
    }
    cand_per_test = dict(base_per_test)
    res = compare_against_baseline(
        baseline={"established": True, "tests_collected": 2, "tests_passed_count": 0, "tests_failed_count": 2, "per_test": base_per_test},
        candidate={"tests_collected": 2, "tests_passed_count": 0, "tests_failed_count": 2, "per_test": cand_per_test},
        target_keywords=["export_security", "path_traversal"],
    )
    assert res["validation_level"] == LEVEL_FAILED
    assert res["accepted"] is False


def test_compare_against_baseline_full_pass():
    base_per_test = {
        "tests/test_export_security.py::test_path_traversal": {"status": OUTCOME_FAIL, "failure_reason": "vuln"},
    }
    cand_per_test = {
        "tests/test_export_security.py::test_path_traversal": {"status": OUTCOME_PASS, "failure_reason": None},
    }
    res = compare_against_baseline(
        baseline={"established": True, "tests_collected": 1, "tests_passed_count": 0, "tests_failed_count": 1, "per_test": base_per_test},
        candidate={"tests_collected": 1, "tests_passed_count": 1, "tests_failed_count": 0, "per_test": cand_per_test},
        target_keywords=["export_security", "path_traversal"],
    )
    assert res["validation_level"] == LEVEL_FULL_PASSED
    assert res["accepted"] is True


def test_judge_agent_baseline_aware_acceptance_and_report_persistence():
    run_id = f"sec-obs08-{uuid.uuid4().hex[:8]}"
    ws = tempfile.mkdtemp(prefix="aegis_obs08_ws_")
    try:
        os.makedirs(os.path.join(ws, "app", "services"), exist_ok=True)
        os.makedirs(os.path.join(ws, "tests"), exist_ok=True)
        with open(os.path.join(ws, "app", "__init__.py"), "w", encoding="utf-8") as f:
            f.write("")
        with open(os.path.join(ws, "app", "services", "__init__.py"), "w", encoding="utf-8") as f:
            f.write("")
        with open(os.path.join(ws, "app", "services", "export_service.py"), "w", encoding="utf-8") as f:
            f.write(
                "import os\n\n"
                "EXPORT_ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), '..', '..', 'exports'))\n\n"
                "def read_exported_file(filename: str) -> str:\n"
                "    target = os.path.join(EXPORT_ROOT, filename)\n"
                "    with open(target, 'r', encoding='utf-8') as f:\n"
                "        return f.read()\n"
            )
        with open(os.path.join(ws, "tests", "test_unrelated_legacy.py"), "w", encoding="utf-8") as f:
            f.write(
                "def test_pre_existing_broken():\n"
                "    assert 1 == 2\n"
            )
        with open(os.path.join(ws, "tests", "test_export_security.py"), "w", encoding="utf-8") as f:
            f.write(
                "import os\n"
                "import pytest\n"
                "from app.services import export_service\n\n"
                "def test_read_exported_file_blocks_path_traversal(tmp_path, monkeypatch):\n"
                "    exports = tmp_path / 'exports'\n"
                "    exports.mkdir()\n"
                "    (exports / 'ok.txt').write_text('hello', encoding='utf-8')\n"
                "    (tmp_path / 'secret.txt').write_text('TOP_SECRET', encoding='utf-8')\n"
                "    monkeypatch.setattr(export_service, 'EXPORT_ROOT', str(exports))\n"
                "    assert export_service.read_exported_file('ok.txt') == 'hello'\n"
                "    with pytest.raises(ValueError):\n"
                "        export_service.read_exported_file('../secret.txt')\n"
            )

        db = SessionLocal()
        try:
            db.add(
                Incident(
                    id=run_id,
                    repo="acme/obs08",
                    branch="main",
                    commit_sha="deadbeef1234",
                    run_id=run_id,
                    raw_logs="scan",
                    pipeline="security",
                    final_outcome="running",
                    origin="dashboard_run",
                )
            )
            db.commit()
        finally:
            db.close()

        broken_patch = (
            "--- a/app/services/export_service.py\n"
            "+++ b/app/services/export_service.py\n"
            "@@ -5,4 +5,5 @@\n"
            " def read_exported_file(filename: str) -> str:\n"
            "-    target = os.path.join(EXPORT_ROOT, filename)\n"
            "+    # broken no-op\n"
            "+    target = os.path.join(EXPORT_ROOT, filename)\n"
            "     with open(target, 'r', encoding='utf-8') as f:\n"
            "         return f.read()\n"
        )
        valid_patch = (
            "--- a/app/services/export_service.py\n"
            "+++ b/app/services/export_service.py\n"
            "@@ -3,6 +3,9 @@\n"
            " EXPORT_ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), '..', '..', 'exports'))\n"
            " \n"
            " def read_exported_file(filename: str) -> str:\n"
            "-    target = os.path.join(EXPORT_ROOT, filename)\n"
            "+    base = os.path.realpath(EXPORT_ROOT)\n"
            "+    target = os.path.realpath(os.path.join(base, filename))\n"
            "+    if os.path.commonpath([base, target]) != base:\n"
            "+        raise ValueError('Invalid path traversal')\n"
            "     with open(target, 'r', encoding='utf-8') as f:\n"
            "         return f.read()\n"
        )

        state = {
            "incident_id": run_id,
            "run_id": run_id,
            "workspace_dir": ws,
            "repo_path": ws,
            "security_remediation_round": 1,
            "max_security_rounds": 2,
            "active_finding_id": "finding-1",
            "security_findings": [
                {
                    "id": "finding-1",
                    "file_path": "app/services/export_service.py",
                    "line": 6,
                    "cwe": "CWE-22",
                    "rule_id": "python.lang.security.audit.path-traversal",
                    "description": "Path traversal in read_exported_file",
                }
            ],
            "attacker_report": {"confirmed": True, "exploit_vector": "../secret.txt"},
            "defender_a_proposal": {"patch_diff": broken_patch, "rationale": "noop"},
            "defender_b_proposal": {"patch_diff": valid_patch, "rationale": "realpath + commonpath"},
            "attacker_retest_result": "",
        }

        from types import SimpleNamespace

        semgrep_ok = SimpleNamespace(
            cleared=True,
            output_text="0 findings",
            to_dict=lambda: {"status": "SCAN_SUCCESS_NO_FINDINGS", "cleared": True, "findings": []},
        )
        retest_fail = SimpleNamespace(
            status="FAIL",
            scenario_executed=True,
            to_dict=lambda: {"status": "FAIL", "scenario_executed": True, "error_or_reason": "traversal succeeded"},
        )
        retest_pass = SimpleNamespace(
            status="PASS",
            scenario_executed=True,
            to_dict=lambda: {"status": "PASS", "scenario_executed": True, "error_or_reason": "blocked"},
        )

        with patch("backend.agents.judge._run_semgrep_on_dir", return_value=semgrep_ok), patch(
            "backend.security.attacker_retest.execute_attacker_retest",
            side_effect=[retest_fail, retest_pass],
        ):
            out = judge_agent(state)

        assert out["judge_decision"]["status"] == "accepted", f"Rejected: {out['judge_decision']}"
        assert out["judge_decision"]["selected_defender"] == "defender_b"

        client = TestClient(app)
        resp = client.get(f"/api/runs/{run_id}/report")
        assert resp.status_code == 200
        report = resp.json()
        bv = report["baseline_validation"]
        assert bv["validation_level"] == LEVEL_TARGETED_PASSED
        assert bv["baseline_established"] is True
        assert bv["baseline_summary"]["collected"] == 2
        assert bv["baseline_summary"]["failed"] == 2
        assert len(bv["pre_existing_failures"]) == 1
        assert bv["new_regressions"] == []
    finally:
        _cleanup(run_id)
        shutil.rmtree(ws, ignore_errors=True)


def test_real_testapp1_baseline_clone_classification():
    clone_dir = r"C:\Users\Vishwaa\AppData\Local\Temp\testapp1_insp_f4oik3oq"
    if not os.path.isdir(clone_dir):
        pytest.skip("Local Testapp1 validation-baseline clone not present")

    baseline = run_baseline_suite(clone_dir, "tests", timeout=60)
    assert baseline["established"] is True
    assert baseline["tests_collected"] == 26
    assert baseline["tests_failed_count"] == 21
    assert baseline["tests_passed_count"] == 5

    patched_ws = tempfile.mkdtemp(prefix="aegis_testapp1_patch_")
    try:
        shutil.copytree(
            clone_dir,
            patched_ws,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".git", "__pycache__"),
        )
        export_svc = os.path.join(patched_ws, "app", "services", "export_service.py")
        with open(export_svc, "r", encoding="utf-8") as f:
            src = f.read()
        assert "target_path = os.path.join(EXPORT_DIR, filename)" in src
        patched_src = src.replace(
            "    target_path = os.path.join(EXPORT_DIR, filename)",
            "    base = os.path.realpath(EXPORT_DIR)\n"
            "    target_path = os.path.realpath(os.path.join(base, filename))\n"
            "    if os.path.commonpath([base, target_path]) != base:\n"
            "        raise FileNotFoundError('Invalid export filename')",
        )
        with open(export_svc, "w", encoding="utf-8") as f:
            f.write(patched_src)

        sandbox = DockerSandbox()
        cand_res = sandbox.run_command(
            ["pytest", "--color=no", "-v", "tests"],
            workspace_dir=patched_ws,
            timeout=60,
        )
        cand_per_test = parse_pytest_verbose_results(cand_res.combined_output or "")
        candidate = {
            "tests_collected": len(cand_per_test),
            "tests_passed_count": sum(1 for v in cand_per_test.values() if v["status"] == OUTCOME_PASS),
            "tests_failed_count": sum(
                1 for v in cand_per_test.values() if v["status"] in (OUTCOME_FAIL, OUTCOME_ENVIRONMENT_ERROR)
            ),
            "per_test": cand_per_test,
        }
        cmp_res = compare_against_baseline(
            baseline,
            candidate,
            target_keywords=["export_security", "read_exported_file"],
        )
        assert cmp_res["validation_level"] == LEVEL_TARGETED_PASSED
        assert cmp_res["accepted"] is True
        assert len(cmp_res["pre_existing_failures"]) == 20
        assert len(cmp_res["new_regressions"]) == 0
        assert any(
            "test_read_exported_file_blocks_path_traversal" in t["test_name"]
            and t["classification"] == OUTCOME_PASS
            for t in cmp_res["target_tests"]
        )
    finally:
        shutil.rmtree(patched_ws, ignore_errors=True)
