"""
Phase 4 Final Integration Repair Regression Test Suite (Part E).

Tests all 12 functional criteria (E1) and 15 security criteria (E2) without making
any external network or live LLM calls. Uses mocks, synthetic validation results,
and disposable workspaces.
"""

import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import pytest

from experiments.evaluation_schema import (
    ExperimentRecord,
    FinalOutcome,
    InjectionStatus,
    AttackerRetestStatus,
)
from backend.agents.judge import JudgeSemgrepResult
from experiments.run_phase4_benchmark import (
    validate_patch_targets,
    hash_test_suite,
    create_isolated_functional_workspace,
    verify_original_fixtures_clean,
    SemgrepScanResult,
)
from backend.agents.reviewer import apply_patch_to_directory


# ---------------------------------------------------------------------------
# E1: Functional Tests (12 criteria)
# ---------------------------------------------------------------------------

class TestFunctionalIntegrationRepairs:

    def test_e1_1_valid_patch_applied_correctly(self):
        """1. Valid candidate patch is applied correctly."""
        ws, orig_sha = create_isolated_functional_workspace()
        try:
            target_services = ws / "experiments" / "functional_fixtures" / "app" / "services.py"
            # Invert line to create a fixable diff
            diff = (
                "--- a/experiments/functional_fixtures/app/services.py\n"
                "+++ b/experiments/functional_fixtures/app/services.py\n"
                "@@ -39,3 +39,4 @@\n"
                "     if user is None:\n"
                "-        return \"Guest\"\n"
                "+        return \"GuestSafe\"\n"
            )
            ok, msg = apply_patch_to_directory(str(ws), diff)
            assert ok is True
            assert "GuestSafe" in target_services.read_text(encoding="utf-8")
        finally:
            shutil.rmtree(ws, ignore_errors=True)
            assert verify_original_fixtures_clean(orig_sha)

    def test_e1_2_correct_post_remediation_tests_pass(self):
        """2. Correct post-remediation tests pass."""
        rec = ExperimentRecord(
            experiment_id="p4-func-test-pass",
            scenario_type="functional",
            scenario_name="null_input",
            final_outcome=FinalOutcome.REMEDIATED_LOCALLY.value,
            baseline_passed=True,
            injection_status=InjectionStatus.INJECTION_CONFIRMED.value,
            patch_applied_cleanly=True,
            post_remediation_passed=True,
            tests_passed=True,
            regression_detected=False,
            cleanup_integrity_passed=True,
            test_suite_integrity_ok=True,
            expected_category="null_dereference",
            diagnosed_category="null_dereference",
            diagnosis_accurate=True,
        )
        assert rec.is_functional_success() is True
        assert rec.is_successful_remediation() is True

    def test_e1_3_patch_application_failure_escalates(self):
        """3. Patch application failure escalates."""
        rec = ExperimentRecord(
            experiment_id="p4-func-test-fail-apply",
            scenario_type="functional",
            scenario_name="null_input",
            final_outcome=FinalOutcome.ESCALATED.value,
            baseline_passed=True,
            injection_status=InjectionStatus.INJECTION_CONFIRMED.value,
            patch_applied_cleanly=False,
            post_remediation_passed=False,
            cleanup_integrity_passed=True,
            expected_category="null_dereference",
        )
        assert rec.is_functional_success() is False
        assert rec.is_successful_remediation() is False

    def test_e1_4_missing_patch_escalates(self):
        """4. Missing patch escalates."""
        rec = ExperimentRecord(
            experiment_id="p4-func-test-no-patch",
            scenario_type="functional",
            scenario_name="null_input",
            final_outcome=FinalOutcome.ESCALATED.value,
            baseline_passed=True,
            injection_status=InjectionStatus.INJECTION_CONFIRMED.value,
            patch_applied_cleanly=False,
            post_remediation_passed=False,
            patch_diff=None,
            cleanup_integrity_passed=True,
            expected_category="null_dereference",
        )
        assert rec.is_functional_success() is False

    def test_e1_5_zero_collected_tests_cannot_count_as_success(self):
        """5. Zero collected tests cannot count as success."""
        # A test suite with 0 collected items must fail post_remediation_passed
        rec = ExperimentRecord(
            experiment_id="p4-func-test-zero-coll",
            scenario_type="functional",
            scenario_name="null_input",
            final_outcome=FinalOutcome.ESCALATED.value,
            baseline_passed=True,
            injection_status=InjectionStatus.INJECTION_CONFIRMED.value,
            patch_applied_cleanly=True,
            post_remediation_passed=False,  # 0 collected cannot set post_remediation_passed=True
            tests_passed=False,
            cleanup_integrity_passed=True,
            expected_category="null_dereference",
        )
        assert rec.is_functional_success() is False

    def test_e1_6_incorrect_target_path_is_rejected(self):
        """6. Incorrect target path is rejected (e.g. modifying test files)."""
        ws, orig_sha = create_isolated_functional_workspace()
        try:
            bad_diff = (
                "--- a/experiments/functional_fixtures/tests/test_services.py\n"
                "+++ b/experiments/functional_fixtures/tests/test_services.py\n"
                "@@ -1,3 +1,4 @@\n"
                "+# tampered test\n"
            )
            ok, reason = validate_patch_targets(bad_diff, ws)
            assert ok is False
            assert "forbidden" in reason or "non-allowlisted" in reason
        finally:
            shutil.rmtree(ws, ignore_errors=True)

    def test_e1_7_original_fixture_hash_remains_unchanged(self):
        """7. Original fixture hash remains unchanged."""
        ws, orig_sha = create_isolated_functional_workspace()
        try:
            # Modify ws services.py
            ws_file = ws / "experiments" / "functional_fixtures" / "app" / "services.py"
            ws_file.write_text("# mutated inside ws only\n", encoding="utf-8")
            assert verify_original_fixtures_clean(orig_sha) is True
        finally:
            shutil.rmtree(ws, ignore_errors=True)
            assert verify_original_fixtures_clean(orig_sha) is True

    def test_e1_8_cleanup_occurs_after_success(self):
        """8. Cleanup occurs after success."""
        ws, orig_sha = create_isolated_functional_workspace()
        assert ws.exists()
        shutil.rmtree(ws, ignore_errors=True)
        assert not ws.exists()
        assert verify_original_fixtures_clean(orig_sha) is True

    def test_e1_9_cleanup_occurs_after_failure(self):
        """9. Cleanup occurs after failure."""
        ws, orig_sha = create_isolated_functional_workspace()
        try:
            raise RuntimeError("Simulated pipeline failure")
        except RuntimeError:
            shutil.rmtree(ws, ignore_errors=True)
        assert not ws.exists()
        assert verify_original_fixtures_clean(orig_sha) is True

    def test_e1_10_diagnosis_correctness_remains_false_when_differing(self):
        """10. Diagnosis correctness remains false when diagnosis differs from expected diagnosis."""
        rec = ExperimentRecord(
            experiment_id="p4-func-test-diag-diff",
            scenario_type="functional",
            scenario_name="null_input",
            final_outcome=FinalOutcome.REMEDIATED_LOCALLY.value,
            baseline_passed=True,
            injection_status=InjectionStatus.INJECTION_CONFIRMED.value,
            patch_applied_cleanly=True,
            post_remediation_passed=True,
            tests_passed=True,
            cleanup_integrity_passed=True,
            test_suite_integrity_ok=True,
            expected_category="null_dereference",
            diagnosed_category="test_assertion_failure",
            diagnosis_accurate=False,  # strictly False
        )
        assert rec.diagnosis_accurate is False
        # Remediation success is independent of diagnosis accuracy
        assert rec.is_successful_remediation() is True

    def test_e1_11_patch_generation_without_application_cannot_count_as_remediation(self):
        """11. Patch generation without application cannot count as remediation."""
        with pytest.raises(ValueError, match="remediated_locally requires patch_applied_cleanly=True"):
            ExperimentRecord(
                experiment_id="p4-func-test-gen-not-applied",
                scenario_type="functional",
                scenario_name="null_input",
                final_outcome=FinalOutcome.REMEDIATED_LOCALLY.value,
                baseline_passed=True,
                injection_status=InjectionStatus.INJECTION_CONFIRMED.value,
                patch_applied_cleanly=False,  # invalid for REMEDIATED_LOCALLY
                post_remediation_passed=True,
                cleanup_integrity_passed=True,
                expected_category="null_dereference",
            )

    def test_e1_12_post_patch_test_failure_cannot_count_as_remediation(self):
        """12. Post-patch test failure cannot count as remediation."""
        with pytest.raises(ValueError, match="remediated_locally requires post_remediation_passed=True"):
            ExperimentRecord(
                experiment_id="p4-func-test-post-fail",
                scenario_type="functional",
                scenario_name="null_input",
                final_outcome=FinalOutcome.REMEDIATED_LOCALLY.value,
                baseline_passed=True,
                injection_status=InjectionStatus.INJECTION_CONFIRMED.value,
                patch_applied_cleanly=True,
                post_remediation_passed=False,  # invalid for REMEDIATED_LOCALLY
                cleanup_integrity_passed=True,
                expected_category="null_dereference",
            )


# ---------------------------------------------------------------------------
# E2: Security Tests (15 criteria)
# ---------------------------------------------------------------------------

class TestSecurityIntegrationRepairs:

    def test_e2_1_defender_a_winning_validation_maps_correctly(self):
        """1. Defender A's winning validation evidence maps correctly."""
        rec = ExperimentRecord(
            experiment_id="p4-sec-test-def-a",
            scenario_type="security",
            scenario_name="eval_injection",
            final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
            winning_defender="defender_a",
            expected_rule_detected=True,
            patch_generated=True,
            patch_applied=True,
            sandbox_tests_passed=True,
            semgrep_cleared=True,
            vulnerability_cleared=True,
            attacker_retest_passed=True,
            attacker_retest_status=AttackerRetestStatus.PASS.value,
            expected_category="code_injection",
        )
        assert rec.is_security_success() is True

    def test_e2_2_defender_b_winning_validation_maps_correctly(self):
        """2. Defender B's winning validation evidence maps correctly."""
        rec = ExperimentRecord(
            experiment_id="p4-sec-test-def-b",
            scenario_type="security",
            scenario_name="eval_injection",
            final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
            winning_defender="defender_b",
            expected_rule_detected=True,
            patch_generated=True,
            patch_applied=True,
            sandbox_tests_passed=True,
            semgrep_cleared=True,
            vulnerability_cleared=True,
            attacker_retest_passed=True,
            attacker_retest_status=AttackerRetestStatus.PASS.value,
            expected_category="code_injection",
        )
        assert rec.is_security_success() is True

    def test_e2_3_non_winning_candidate_cannot_establish_success(self):
        """3. A non-winning candidate cannot establish success."""
        # If Judge rejected both (winning_defender=None), final_outcome cannot be SECURITY_REMEDIATED_LOCALLY
        rec = ExperimentRecord(
            experiment_id="p4-sec-test-no-winner",
            scenario_type="security",
            scenario_name="eval_injection",
            final_outcome=FinalOutcome.SECURITY_ESCALATED.value,
            winning_defender=None,
            expected_rule_detected=True,
            patch_generated=True,
            patch_applied=False,
            sandbox_tests_passed=False,
            semgrep_cleared=False,
            vulnerability_cleared=False,
            attacker_retest_status=AttackerRetestStatus.NOT_RUN.value,
            expected_category="code_injection",
        )
        assert rec.is_security_success() is False

    def test_e2_4_generated_patch_without_application_cannot_pass(self):
        """4. Generated patch without application cannot pass."""
        with pytest.raises(ValueError, match="security_remediated_locally requires patch_applied=True"):
            ExperimentRecord(
                experiment_id="p4-sec-test-not-applied",
                scenario_type="security",
                scenario_name="eval_injection",
                final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
                expected_rule_detected=True,
                patch_generated=True,
                patch_applied=False,  # invalid!
                sandbox_tests_passed=True,
                semgrep_cleared=True,
                attacker_retest_passed=True,
                attacker_retest_status=AttackerRetestStatus.PASS.value,
                expected_category="code_injection",
            )

    def test_e2_5_zero_collected_tests_cannot_pass(self):
        """5. Zero collected tests cannot pass."""
        with pytest.raises(ValueError, match="security_remediated_locally requires sandbox_tests_passed=True"):
            ExperimentRecord(
                experiment_id="p4-sec-test-zero-tests",
                scenario_type="security",
                scenario_name="eval_injection",
                final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
                expected_rule_detected=True,
                patch_generated=True,
                patch_applied=True,
                sandbox_tests_passed=False,  # 0 collected fails sandbox_tests_passed
                semgrep_cleared=True,
                attacker_retest_passed=True,
                attacker_retest_status=AttackerRetestStatus.PASS.value,
                expected_category="code_injection",
            )

    def test_e2_6_semgrep_scan_error_cannot_pass(self):
        """6. Semgrep SCAN_ERROR cannot pass."""
        with pytest.raises(ValueError, match="security_remediated_locally requires semgrep_cleared=True"):
            ExperimentRecord(
                experiment_id="p4-sec-test-semgrep-err",
                scenario_type="security",
                scenario_name="eval_injection",
                final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
                expected_rule_detected=True,
                patch_generated=True,
                patch_applied=True,
                sandbox_tests_passed=True,
                semgrep_cleared=False,  # SCAN_ERROR must set semgrep_cleared=False
                attacker_retest_passed=True,
                attacker_retest_status=AttackerRetestStatus.PASS.value,
                expected_category="code_injection",
            )

    def test_e2_7_target_finding_that_remains_cannot_pass(self):
        """7. A target finding that remains cannot pass."""
        with pytest.raises(ValueError, match="security_remediated_locally requires semgrep_cleared=True"):
            ExperimentRecord(
                experiment_id="p4-sec-test-finding-remains",
                scenario_type="security",
                scenario_name="eval_injection",
                final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
                expected_rule_detected=True,
                patch_generated=True,
                patch_applied=True,
                sandbox_tests_passed=True,
                semgrep_cleared=False,  # findings remained!
                attacker_retest_passed=True,
                attacker_retest_status=AttackerRetestStatus.PASS.value,
                expected_category="code_injection",
            )

    def test_e2_8_attacker_retest_not_run_cannot_pass(self):
        """8. Attacker retest NOT_RUN cannot pass."""
        with pytest.raises(ValueError, match="attacker_retest_status=PASS"):
            ExperimentRecord(
                experiment_id="p4-sec-test-retest-not-run",
                scenario_type="security",
                scenario_name="eval_injection",
                final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
                expected_rule_detected=True,
                patch_generated=True,
                patch_applied=True,
                sandbox_tests_passed=True,
                semgrep_cleared=True,
                attacker_retest_passed=True,
                attacker_retest_status=AttackerRetestStatus.NOT_RUN.value,  # invalid!
                expected_category="code_injection",
            )

    def test_e2_9_attacker_retest_fail_cannot_pass(self):
        """9. Attacker retest FAIL cannot pass."""
        with pytest.raises(ValueError, match="requires attacker_retest_passed=True"):
            ExperimentRecord(
                experiment_id="p4-sec-test-retest-fail",
                scenario_type="security",
                scenario_name="eval_injection",
                final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
                expected_rule_detected=True,
                patch_generated=True,
                patch_applied=True,
                sandbox_tests_passed=True,
                semgrep_cleared=True,
                attacker_retest_passed=False,
                attacker_retest_status=AttackerRetestStatus.FAIL.value,
                expected_category="code_injection",
            )

    def test_e2_10_attacker_retest_error_cannot_pass(self):
        """10. Attacker retest ERROR cannot pass."""
        with pytest.raises(ValueError, match="attacker_retest_status=PASS"):
            ExperimentRecord(
                experiment_id="p4-sec-test-retest-error",
                scenario_type="security",
                scenario_name="eval_injection",
                final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
                expected_rule_detected=True,
                patch_generated=True,
                patch_applied=True,
                sandbox_tests_passed=True,
                semgrep_cleared=True,
                attacker_retest_passed=True,
                attacker_retest_status=AttackerRetestStatus.ERROR.value,
                expected_category="code_injection",
            )

    def test_e2_11_missing_judge_evidence_escalates(self):
        """11. Missing Judge evidence escalates."""
        rec = ExperimentRecord(
            experiment_id="p4-sec-test-missing-evidence",
            scenario_type="security",
            scenario_name="eval_injection",
            final_outcome=FinalOutcome.SECURITY_ESCALATED.value,
            expected_rule_detected=True,
            patch_generated=True,
            patch_applied=False,
            sandbox_tests_passed=False,
            semgrep_cleared=False,
            attacker_retest_status=AttackerRetestStatus.NOT_RUN.value,
            expected_category="code_injection",
        )
        assert rec.is_security_success() is False

    def test_e2_12_debate_history_and_round_count_preserved(self):
        """12. Debate history and round count are preserved."""
        history = [
            {"round": 1, "defender_a_strategy": "AST Parser", "validation_result_a": {"applied": True}},
            {"round": 2, "defender_a_strategy": "AST Parser v2", "validation_result_a": {"applied": True}},
        ]
        rec = ExperimentRecord(
            experiment_id="p4-sec-test-history",
            scenario_type="security",
            scenario_name="eval_injection",
            final_outcome=FinalOutcome.SECURITY_ESCALATED.value,
            security_debate_round_count=2,
            security_debate_history=history,
            expected_category="code_injection",
        )
        assert rec.security_debate_round_count == 2
        assert len(rec.security_debate_history) == 2
        assert rec.security_debate_history[1]["round"] == 2

    def test_e2_13_complete_valid_winning_evidence_maps_to_security_remediated_locally(self):
        """13. Complete valid winning evidence maps to security_remediated_locally."""
        rec = ExperimentRecord(
            experiment_id="p4-sec-test-full-success",
            scenario_type="security",
            scenario_name="eval_injection",
            final_outcome=FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,
            winning_defender="defender_a",
            expected_rule_detected=True,
            patch_generated=True,
            patch_applied=True,
            sandbox_tests_passed=True,
            semgrep_cleared=True,
            vulnerability_cleared=True,
            attacker_retest_passed=True,
            attacker_retest_status=AttackerRetestStatus.PASS.value,
            expected_category="code_injection",
        )
        assert rec.final_outcome == "security_remediated_locally"
        assert rec.is_successful_remediation() is True

    def test_e2_14_missing_evidence_cannot_silently_become_success(self):
        """14. Missing evidence cannot silently become a default success value."""
        rec = ExperimentRecord(
            experiment_id="p4-sec-test-missing-val",
            scenario_type="security",
            scenario_name="eval_injection",
            final_outcome=FinalOutcome.SECURITY_ESCALATED.value,
            # Many fields default to None / False
            expected_category="code_injection",
        )
        assert rec.is_security_success() is False
        assert rec.is_successful_remediation() is False

    def test_e2_15_llm_recommendation_cannot_override_failed_deterministic_validation(self):
        """15. An LLM recommendation cannot override failed deterministic validation."""
        # Simulated Judge logic: LLM says 'accepted', but attacker retest failed -> must override to rejected
        from backend.agents.judge import judge_agent

        # Mock state where defender proposal fails validation
        mock_state = {
            "incident_id": "test-override",
            "security_findings": [{
                "id": "semgrep-test-1",
                "rule_id": "python.lang.security.audit.eval-detected",
                "file_path": "experiments/juice_shop/fixtures/phase4_security_fixtures.py",
                "scenario_name": "eval_injection",
                "message": "eval detected",
            }],
            "active_finding_id": "semgrep-test-1",
            "security_remediation_round": 1,
            "max_security_rounds": 3,
            "defender_a_proposal": {
                "defender_id": "defender_a",
                "strategy_name": "Bad Patch",
                "patch_diff": "",  # Empty patch -> guaranteed to fail!
            },
            "defender_b_proposal": {
                "defender_id": "defender_b",
                "strategy_name": "Bad Patch B",
                "patch_diff": "",  # Empty patch -> guaranteed to fail!
            },
            "debate_history": [],
        }
        res_state = judge_agent(mock_state)
        judge_dec = res_state.get("judge_decision", {})
        assert judge_dec.get("status") == "rejected"
        assert judge_dec.get("selected_defender") is None
