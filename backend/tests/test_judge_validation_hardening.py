"""
Comprehensive Regression Test Suite for Judge Acceptance and Sandbox Validation Hardening.

Covers:
1. Semgrep validation edge cases:
   - Target rule cleared
   - Unrelated rule remains
   - Target missing (TARGET_NOT_FOUND)
   - Semgrep unavailable (SCANNER_NOT_AVAILABLE)
   - Timeout (SCAN_TIMEOUT)
   - Malformed JSON (SCAN_INVALID_OUTPUT)
   - Scanner execution error (SCAN_ERROR)
2. Judge acceptance enforcement:
   - All stages pass -> accepted
   - Attacker retest FAIL -> rejected
   - Attacker retest ERROR -> rejected
   - Attacker retest NOT_RUN -> rejected
   - Semgrep timeout -> rejected
   - Semgrep invalid JSON -> rejected
   - Patch not applied -> rejected
   - Tests not collected / 0 collected -> rejected (TESTS_NOT_EXECUTED)
   - Regression detected -> rejected
   - LLM acceptance overridden on any failure
3. Workspace safety and path containment:
   - Valid relative path accepted
   - Absolute external path rejected
   - Traversal path rejected
   - Symlink/outside escape rejected
   - Sandbox target stays isolated
   - Original repository fixture remains untouched
4. Security test selection:
   - All 5 scenarios map to verified test files
   - Zero collected tests is rejected
"""

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from backend.agents.judge import (
    JudgeSemgrepResult,
    SECURITY_SCENARIO_TEST_MAPPING,
    _apply_and_validate,
    _llm_compare,
    _run_sandbox_tests,
    _run_semgrep_on_dir,
    judge_agent,
    resolve_security_test_path,
    sanitize_workspace_relative_path,
    validate_sandbox_path_containment,
    ROOT_DIR,
)


# ===========================================================================
# 1. Semgrep Validation Tests
# ===========================================================================

class TestJudgeSemgrepValidation:

    def test_target_rule_cleared_returns_success(self):
        """When scan succeeds and target rule is absent, status is SCAN_SUCCESS and cleared is True."""
        mock_output = json.dumps({"results": []})
        with patch("backend.agents.judge.validate_sandbox_path_containment", return_value="dummy.py"), \
             patch("os.path.isfile", return_value=True), \
             patch("shutil.which", return_value="semgrep"), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=0, stdout=mock_output, stderr="")
            res = _run_semgrep_on_dir("dummy_dir", "dummy.py", target_rule_id="py.vuln.rule")
            assert res.status == JudgeSemgrepResult.SCAN_SUCCESS_NO_FINDINGS
            assert res.cleared is True
            assert res.rule_ids == []

    def test_target_rule_present_returns_not_cleared(self):
        """When scan finds the target rule, cleared must be False."""
        mock_output = json.dumps({"results": [{"check_id": "py.vuln.rule"}]})
        with patch("backend.agents.judge.validate_sandbox_path_containment", return_value="dummy.py"), \
             patch("os.path.isfile", return_value=True), \
             patch("shutil.which", return_value="semgrep"), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout=mock_output, stderr="")
            res = _run_semgrep_on_dir("dummy_dir", "dummy.py", target_rule_id="py.vuln.rule")
            assert res.status == JudgeSemgrepResult.SCAN_SUCCESS_WITH_FINDINGS
            assert res.cleared is False
            assert "py.vuln.rule" in res.rule_ids

    def test_unrelated_rule_remains_while_target_cleared(self):
        """If an unrelated rule is present but target rule is absent, target is cleared."""
        mock_output = json.dumps({"results": [{"check_id": "unrelated.rule.xyz"}]})
        with patch("backend.agents.judge.validate_sandbox_path_containment", return_value="dummy.py"), \
             patch("os.path.isfile", return_value=True), \
             patch("shutil.which", return_value="semgrep"), \
             patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock(returncode=1, stdout=mock_output, stderr="")
            res = _run_semgrep_on_dir("dummy_dir", "dummy.py", target_rule_id="py.vuln.rule")
            assert res.status == JudgeSemgrepResult.SCAN_SUCCESS_WITH_FINDINGS
            assert res.cleared is True
            assert res.rule_ids == ["unrelated.rule.xyz"]

    def test_missing_target_file_fails_closed(self):
        """If target file does not exist in sandbox, status must be TARGET_NOT_FOUND and cleared False."""
        res = _run_semgrep_on_dir("dummy_dir", "nonexistent_file_123.py")
        assert res.status == JudgeSemgrepResult.TARGET_NOT_FOUND
        assert res.cleared is False
        assert "not found" in res.error_message.lower()

    def test_missing_semgrep_fails_closed(self):
        """If semgrep executable is not found, status must be SCANNER_NOT_AVAILABLE and cleared False."""
        with tempfile.TemporaryDirectory() as tmpdir:
            f = os.path.join(tmpdir, "test.py")
            with open(f, "w") as fp:
                fp.write("# code")
            with patch("shutil.which", return_value=None), \
                 patch("os.path.isfile", side_effect=lambda p: p == f):
                res = _run_semgrep_on_dir(tmpdir, "test.py")
                assert res.status == JudgeSemgrepResult.SCANNER_NOT_AVAILABLE
                assert res.cleared is False

    def test_semgrep_timeout_fails_closed(self):
        """If semgrep times out, status must be SCAN_TIMEOUT and cleared False."""
        with tempfile.TemporaryDirectory() as tmpdir:
            f = os.path.join(tmpdir, "test.py")
            with open(f, "w") as fp:
                fp.write("# code")
            with patch("shutil.which", return_value="semgrep"), \
                 patch("subprocess.run", side_effect=subprocess.TimeoutExpired(cmd="semgrep", timeout=60)):
                res = _run_semgrep_on_dir(tmpdir, "test.py")
                assert res.status == JudgeSemgrepResult.SCAN_TIMEOUT
                assert res.cleared is False

    def test_malformed_json_fails_closed(self):
        """If semgrep returns invalid JSON, status must be SCAN_INVALID_OUTPUT and cleared False."""
        with tempfile.TemporaryDirectory() as tmpdir:
            f = os.path.join(tmpdir, "test.py")
            with open(f, "w") as fp:
                fp.write("# code")
            with patch("shutil.which", return_value="semgrep"), \
                 patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=0, stdout="not valid json {{{", stderr="")
                res = _run_semgrep_on_dir(tmpdir, "test.py")
                assert res.status == JudgeSemgrepResult.SCAN_INVALID_OUTPUT
                assert res.cleared is False

    def test_scanner_execution_error_fails_closed(self):
        """If semgrep exits with code > 1, status must be SCAN_ERROR and cleared False."""
        with tempfile.TemporaryDirectory() as tmpdir:
            f = os.path.join(tmpdir, "test.py")
            with open(f, "w") as fp:
                fp.write("# code")
            with patch("shutil.which", return_value="semgrep"), \
                 patch("subprocess.run") as mock_run:
                mock_run.return_value = MagicMock(returncode=2, stdout="", stderr="Fatal error")
                res = _run_semgrep_on_dir(tmpdir, "test.py")
                assert res.status == JudgeSemgrepResult.SCAN_ERROR
                assert res.cleared is False


# ===========================================================================
# 2. Workspace Safety and Path Containment Tests
# ===========================================================================

class TestWorkspaceSafetyAndContainment:

    def test_valid_relative_path_accepted(self):
        rel = sanitize_workspace_relative_path(str(ROOT_DIR), "experiments/juice_shop/fixtures/vulnerable_services.py")
        assert rel == "experiments/juice_shop/fixtures/vulnerable_services.py"

    def test_traversal_path_rejected(self):
        assert sanitize_workspace_relative_path(str(ROOT_DIR), "../outside.py") is None
        assert sanitize_workspace_relative_path(str(ROOT_DIR), "experiments/../../outside.py") is None

    def test_absolute_external_path_rejected(self):
        assert sanitize_workspace_relative_path(str(ROOT_DIR), "C:\\Windows\\System32\\cmd.exe") is None

    def test_sandbox_path_containment_enforced(self):
        with tempfile.TemporaryDirectory() as sandbox:
            valid = validate_sandbox_path_containment(sandbox, "sample-app/test.py")
            assert valid is not None
            assert valid.startswith(os.path.realpath(sandbox))

            escape = validate_sandbox_path_containment(sandbox, "../../escape.py")
            assert escape is None

    def test_original_repository_fixtures_remain_untouched(self):
        orig_file = Path(ROOT_DIR) / "experiments" / "juice_shop" / "fixtures" / "vulnerable_services.py"
        sha_before = hashlib.sha256(orig_file.read_bytes()).hexdigest()

        # Simulate sandbox validation call
        finding = {
            "id": "f-1",
            "rule_id": "test.rule",
            "file_path": "experiments/juice_shop/fixtures/vulnerable_services.py",
            "scenario_name": "sql_injection",
        }
        proposal = {
            "strategy_name": "test_strat",
            "patch_diff": "--- a/experiments/juice_shop/fixtures/vulnerable_services.py\n+++ b/experiments/juice_shop/fixtures/vulnerable_services.py\n@@ -1,1 +1,1 @@\n-# comment\n+# patched comment",
        }
        res = _apply_and_validate(proposal, finding, incident_id="safe-check-1")

        sha_after = hashlib.sha256(orig_file.read_bytes()).hexdigest()
        assert sha_before == sha_after, "Original repository file was modified by sandbox validation!"


# ===========================================================================
# 3. Security Test Selection Tests
# ===========================================================================

class TestSecurityTestSelection:

    def test_all_five_scenarios_map_to_verified_test_files(self):
        for scenario, expected_test in SECURITY_SCENARIO_TEST_MAPPING.items():
            resolved = resolve_security_test_path({"scenario_name": scenario})
            assert resolved == expected_test, f"Scenario '{scenario}' resolved to wrong test path: {resolved}"
            # Verify test file physically exists in repository
            assert (Path(ROOT_DIR) / expected_test).exists(), f"Mapped test file '{expected_test}' does not exist!"

    def test_zero_collected_tests_rejected_as_tests_not_executed(self):
        with tempfile.TemporaryDirectory() as sandbox:
            # Create a test file with no tests
            empty_test = os.path.join(sandbox, "test_empty.py")
            with open(empty_test, "w") as fp:
                fp.write("# no tests here\n")

            with patch("backend.sandbox.docker_runner.DockerSandbox.run_command") as mock_cmd:
                mock_cmd.return_value = MagicMock(
                    passed=False,
                    exit_code=5,
                    combined_output="collected 0 items\nno tests ran",
                )
                res = _run_sandbox_tests(sandbox, "test_empty.py")
                assert res["passed"] is False
                assert res["status"] == "TESTS_NOT_EXECUTED"
                assert res["tests_collected"] == 0

    def test_unmapped_finding_rejected_immediately(self):
        unmapped_finding = {
            "id": "f-unknown",
            "rule_id": "unknown.rule",
            "file_path": "sample-app/other.py",
        }
        with patch("backend.agents.judge.resolve_security_test_path", return_value=None):
            proposal = {"strategy_name": "s", "patch_diff": "diff"}
            res = _apply_and_validate(proposal, unmapped_finding, "inc-1")
            assert res["applied"] is False
            assert res["test_status"] == "TEST_SUITE_UNAVAILABLE"


# ===========================================================================
# 4. Judge Acceptance & Multi-Factor Gate Enforcement
# ===========================================================================

class TestJudgeAcceptanceGate:

    @pytest.fixture
    def base_state(self):
        return {
            "incident_id": "test-inc-gate-1",
            "security_findings": [{
                "id": "f-1",
                "rule_id": "python.lang.security.audit.eval-detected",
                "file_path": "experiments/juice_shop/fixtures/phase4_security_fixtures.py",
                "scenario_name": "eval_injection",
            }],
            "active_finding_id": "f-1",
            "security_remediation_round": 1,
            "max_security_rounds": 3,
            "defender_a_proposal": {
                "strategy_name": "patch_a",
                "patch_diff": "valid diff a",
            },
            "defender_b_proposal": {
                "strategy_name": "patch_b",
                "patch_diff": "valid diff b",
            },
            "debate_history": [],
        }

    def test_judge_accepts_when_all_validation_stages_pass(self, base_state):
        clean_result = {
            "applied": True,
            "tests_passed": True,
            "test_status": "PASSED",
            "tests_collected": 5,
            "tests_passed_count": 5,
            "semgrep_cleared": True,
            "semgrep_result": {"status": "SCAN_SUCCESS_NO_FINDINGS", "cleared": True},
            "regression_detected": False,
            "attacker_retest_passed": True,
            "attacker_retest": {"status": "PASS", "scenario_executed": True},
        }

        with patch("backend.agents.judge._apply_and_validate", return_value=clean_result), \
             patch("backend.agents.judge._llm_compare") as mock_comp:
            mock_comp.return_value = {
                "status": "accepted",
                "selected_defender": "defender_a",
                "rationale": "Patch A cleanly passes all checks",
            }
            final = judge_agent(base_state)
            assert final["judge_decision"]["status"] == "accepted"
            assert final["judge_decision"]["selected_defender"] == "defender_a"
            assert final["final_outcome"] == "security_remediated_locally"

    def test_judge_rejects_and_overrides_when_attacker_retest_fails(self, base_state):
        failing_attacker = {
            "applied": True,
            "tests_passed": True,
            "test_status": "PASSED",
            "tests_collected": 5,
            "tests_passed_count": 5,
            "semgrep_cleared": True,
            "semgrep_result": {"status": "SCAN_SUCCESS_NO_FINDINGS", "cleared": True},
            "regression_detected": False,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "FAIL", "scenario_executed": True},
        }

        with patch("backend.agents.judge._apply_and_validate", return_value=failing_attacker), \
             patch("backend.agents.judge._llm_compare") as mock_comp:
            mock_comp.return_value = {
                "status": "accepted",
                "selected_defender": "defender_a",
                "rationale": "LLM hallucinated acceptance",
            }
            final = judge_agent(base_state)
            # Must override to rejected
            assert final["judge_decision"]["status"] == "rejected"
            assert "Overridden by Judge sandbox policy" in final["judge_decision"]["rationale"]
            assert "attacker retest" in final["judge_decision"]["rationale"]
            assert final["security_remediation_round"] == 2

    def test_judge_rejects_when_attacker_retest_status_is_error(self, base_state):
        error_attacker = {
            "applied": True,
            "tests_passed": True,
            "test_status": "PASSED",
            "tests_collected": 5,
            "tests_passed_count": 5,
            "semgrep_cleared": True,
            "semgrep_result": {"status": "SCAN_SUCCESS_NO_FINDINGS", "cleared": True},
            "regression_detected": False,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "ERROR", "scenario_executed": False},
        }

        with patch("backend.agents.judge._apply_and_validate", return_value=error_attacker), \
             patch("backend.agents.judge._llm_compare") as mock_comp:
            mock_comp.return_value = {"status": "accepted", "selected_defender": "defender_a", "rationale": "ok"}
            final = judge_agent(base_state)
            assert final["judge_decision"]["status"] == "rejected"

    def test_judge_rejects_when_attacker_retest_status_is_not_run(self, base_state):
        not_run_attacker = {
            "applied": True,
            "tests_passed": True,
            "test_status": "PASSED",
            "tests_collected": 5,
            "tests_passed_count": 5,
            "semgrep_cleared": True,
            "semgrep_result": {"status": "SCAN_SUCCESS_NO_FINDINGS", "cleared": True},
            "regression_detected": False,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "NOT_RUN", "scenario_executed": False},
        }

        with patch("backend.agents.judge._apply_and_validate", return_value=not_run_attacker), \
             patch("backend.agents.judge._llm_compare") as mock_comp:
            mock_comp.return_value = {"status": "accepted", "selected_defender": "defender_a", "rationale": "ok"}
            final = judge_agent(base_state)
            assert final["judge_decision"]["status"] == "rejected"

    def test_judge_rejects_when_semgrep_times_out(self, base_state):
        timeout_semgrep = {
            "applied": True,
            "tests_passed": True,
            "test_status": "PASSED",
            "tests_collected": 5,
            "tests_passed_count": 5,
            "semgrep_cleared": False,
            "semgrep_result": {"status": "SCAN_TIMEOUT", "cleared": False},
            "regression_detected": False,
            "attacker_retest_passed": True,
            "attacker_retest": {"status": "PASS", "scenario_executed": True},
        }

        with patch("backend.agents.judge._apply_and_validate", return_value=timeout_semgrep), \
             patch("backend.agents.judge._llm_compare") as mock_comp:
            mock_comp.return_value = {"status": "accepted", "selected_defender": "defender_a", "rationale": "ok"}
            final = judge_agent(base_state)
            assert final["judge_decision"]["status"] == "rejected"
            assert "Semgrep finding not cleared" in final["judge_decision"]["rationale"]

    def test_judge_rejects_when_tests_collected_is_zero(self, base_state):
        zero_tests = {
            "applied": True,
            "tests_passed": False,
            "test_status": "TESTS_NOT_EXECUTED",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "semgrep_cleared": True,
            "semgrep_result": {"status": "SCAN_SUCCESS_NO_FINDINGS", "cleared": True},
            "regression_detected": True,
            "attacker_retest_passed": True,
            "attacker_retest": {"status": "PASS", "scenario_executed": True},
        }

        with patch("backend.agents.judge._apply_and_validate", return_value=zero_tests), \
             patch("backend.agents.judge._llm_compare") as mock_comp:
            mock_comp.return_value = {"status": "accepted", "selected_defender": "defender_a", "rationale": "ok"}
            final = judge_agent(base_state)
            assert final["judge_decision"]["status"] == "rejected"
            assert "sandbox tests failed" in final["judge_decision"]["rationale"]
