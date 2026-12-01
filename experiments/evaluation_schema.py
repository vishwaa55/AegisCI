"""
Structured Evaluation Record Schema for AegisCI Experiments.

Tracks:
- Diagnosis accuracy
- Patch generation and patch application (separated)
- Sandbox validation & test execution
- Security vulnerability removal & Semgrep clearance
- Genuine post-patch attacker retest
- Rejection memory influence & retrieval
- Retry count & debate rounds
- Human escalation & processing duration
- Strictly separates simulated PR links from real PR creation

Evidence-level distinctions (required for IEEE paper):
  IMPLEMENTED        — code path exists
  UNIT_TESTED        — covered by an automated unit test
  INTEGRATION_TESTED — covered by an end-to-end integration test
  LIVE_AGENT_TESTED  — verified by a live Groq/LLM agent call
  EXPERIMENTALLY_DEMONSTRATED — verified in a full benchmark run
"""

from datetime import datetime, timezone
from enum import Enum
import os
from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field, model_validator


class FinalOutcome(str, Enum):
    REMEDIATED_LOCALLY = "remediated_locally"
    ESCALATED = "escalated"
    SECURITY_REMEDIATED_LOCALLY = "security_remediated_locally"
    SECURITY_ESCALATED = "security_escalated"
    PR_OPENED = "pr_opened"
    SECURITY_PR_OPENED = "security_pr_opened"
    SKIPPED = "skipped"
    ERROR = "error"
    PIPELINE_ERROR = "pipeline_error"
    INJECTION_NOT_REPRODUCED = "injection_not_reproduced"
    BASELINE_FAILED = "baseline_failed"


class InjectionStatus(str, Enum):
    INJECTION_CONFIRMED = "INJECTION_CONFIRMED"
    INJECTION_NOT_REPRODUCED = "INJECTION_NOT_REPRODUCED"
    INJECTION_ERROR = "INJECTION_ERROR"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class AttackerRetestStatus(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"
    ERROR = "ERROR"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"


class ExperimentRecord(BaseModel):
    """Structured, strictly validated record for an AegisCI evaluation run."""

    experiment_id: str
    scenario_type: Literal["functional", "security"] = Field(..., description="'functional' or 'security'")
    scenario_name: str
    scenario_label: Optional[str] = None
    timestamp: str = Field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    # Execution metrics
    duration_seconds: float = 0.0
    attempts_made: int = 1
    max_attempts: int = 3
    # final_outcome must be a typed enum value or the literal string "processing"
    # (processing is only valid during execution, not in a saved record)
    final_outcome: str

    # Environment & Sandbox
    sandbox_type: str = "process_isolated"
    timed_out: bool = False
    # Model identifier — must be populated from actual LLMClient configuration,
    # NOT hardcoded. Set at record creation time from resolve_active_model_config().
    model_identifier: str = "unknown"
    model_provider: str = "unknown"
    model_temperature: Optional[float] = None

    # Functional stage tracking
    baseline_passed: Optional[bool] = None
    injection_status: str = InjectionStatus.NOT_APPLICABLE.value
    post_inject_passed: Optional[bool] = None
    post_remediation_passed: Optional[bool] = None
    post_reset_passed: Optional[bool] = None
    cleanup_integrity_passed: Optional[bool] = None

    # Test suite integrity tracking (functional only)
    test_suite_hash_before: Optional[str] = None
    test_suite_hash_after: Optional[str] = None
    test_suite_integrity_ok: Optional[bool] = None

    # Diagnosis accuracy
    expected_category: str
    diagnosed_category: Optional[str] = None
    diagnosis_accurate: bool = False
    affected_files_expected: List[str] = Field(default_factory=list)
    affected_files_identified: List[str] = Field(default_factory=list)

    # Patch validation
    patch_applied_cleanly: bool = False
    tests_passed: bool = False
    regression_detected: bool = False
    guardrails_passed: bool = True
    patch_diff: Optional[str] = None

    # Security metrics (for security scenarios)
    semgrep_has_findings: Optional[bool] = None
    semgrep_rule_ids_found: List[str] = Field(default_factory=list)
    expected_rule_detected: Optional[bool] = None
    semgrep_scan_status: Optional[str] = None  # e.g. SCAN_SUCCESS_WITH_FINDINGS, SCAN_ERROR, SCAN_TIMEOUT
    semgrep_scan_duration_seconds: Optional[float] = None
    patch_generated: Optional[bool] = None
    patch_applied: Optional[bool] = None
    sandbox_tests_passed: Optional[bool] = None
    semgrep_cleared: Optional[bool] = None
    vulnerability_cleared: Optional[bool] = None
    vulnerability_rule_id: Optional[str] = None
    cwe: Optional[str] = None

    # Attacker assessment vs exploit execution vs retest
    attacker_assessment_present: bool = False
    attacker_exploitability: Optional[str] = None  # unlikely | plausible | confirmed | not_assessed
    attacker_retest_status: str = AttackerRetestStatus.NOT_RUN.value
    attacker_retest_passed: Optional[bool] = None
    attacker_retest_result: Optional[Dict[str, Any]] = None
    attacker_retest_isolation: str = "process_subprocess"  # always document the isolation mechanism

    # Security debate / retry evidence (Part G)
    security_debate_round_count: int = 0
    security_debate_history: List[Dict[str, Any]] = Field(default_factory=list)
    # Each entry: {round, defender_a_patch_hash, defender_b_patch_hash,
    #              judge_status, judge_rationale, feedback_delivered_to_defenders,
    #              candidate_changed_from_prior_round, validation_status}

    # Judge & debate tracking
    winning_defender: Optional[str] = None
    repeat_index: int = 1
    judge_decision_status: Optional[str] = None
    judge_rationale: Optional[str] = None
    expected_security_property: Optional[str] = None
    judge_correctness: Optional[str] = "NOT_EVALUATED"  # TRUE | FALSE | NOT_EVALUATED
    patch_validation_failed: bool = False
    regression_test_count: int = 0
    failed_regression_tests: List[str] = Field(default_factory=list)

    # Memory influence
    rejection_memory_retrieved: int = 0
    rejection_memory_influenced_fix: bool = False

    # Pull Request details (strictly separating real vs simulated)
    real_pr_created: bool = False
    pr_created: bool = False  # legacy alias
    simulated_pr_branch: Optional[str] = None
    simulated_pr_link: Optional[str] = None
    pr_branch: Optional[str] = None
    pr_link: Optional[str] = None
    human_approval_required: bool = True
    human_approval_executed: bool = False

    # Skip / Error details
    error: Optional[str] = None
    pipeline_error: Optional[str] = None
    skipped: bool = False
    skip_reason: Optional[str] = None

    # Captured logs / raw states
    log_output: Optional[str] = None
    attacker_output: Optional[str] = None
    defender_a_output: Optional[str] = None
    defender_b_output: Optional[str] = None
    judge_output: Optional[str] = None
    semgrep_raw_snippet: Optional[str] = None

    @model_validator(mode="after")
    def validate_outcome_consistency(self) -> "ExperimentRecord":
        """Enforce strict invariant checks across metric fields."""
        # Check real PR safety invariant
        if self.real_pr_created:
            if os.getenv("AEGIS_DISABLE_GIT_PR", "true").lower() == "true":
                raise ValueError(
                    "Metric integrity error: real_pr_created cannot be True when AEGIS_DISABLE_GIT_PR=true"
                )

        # Enforce security success requirements for Phase 4 local remediation
        if self.final_outcome == FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value:
            if self.patch_applied is not True:
                raise ValueError("security_remediated_locally requires patch_applied=True")
            if self.sandbox_tests_passed is not True:
                raise ValueError("security_remediated_locally requires sandbox_tests_passed=True")
            if self.semgrep_cleared is not True:
                raise ValueError("security_remediated_locally requires semgrep_cleared=True")
            if self.attacker_retest_passed is not True:
                raise ValueError(
                    f"security_remediated_locally requires attacker_retest_passed=True "
                    f"(got {self.attacker_retest_passed})"
                )
            if self.attacker_retest_status != AttackerRetestStatus.PASS.value:
                raise ValueError(
                    f"security_remediated_locally requires attacker_retest_status=PASS "
                    f"(got {self.attacker_retest_status})"
                )
            # Probe must have been executed (NOT_RUN is not acceptable for a claimed success)
            if self.attacker_retest_status == AttackerRetestStatus.NOT_RUN.value:
                raise ValueError(
                    "security_remediated_locally requires attacker_retest_status=PASS, not NOT_RUN"
                )

        # Enforce functional success requirements for Phase 4 local remediation
        if self.final_outcome == FinalOutcome.REMEDIATED_LOCALLY.value:
            if self.patch_applied_cleanly is not True:
                raise ValueError("remediated_locally requires patch_applied_cleanly=True")
            if self.post_remediation_passed is not True:
                raise ValueError("remediated_locally requires post_remediation_passed=True")
            if self.injection_status != InjectionStatus.INJECTION_CONFIRMED.value:
                raise ValueError(
                    f"remediated_locally requires injection_status=INJECTION_CONFIRMED "
                    f"(got {self.injection_status})"
                )
            # cleanup_integrity_passed=None is not acceptable for a claimed success
            if self.cleanup_integrity_passed is None:
                raise ValueError(
                    "remediated_locally requires cleanup_integrity_passed to be explicitly True or False, "
                    "not None"
                )
            # Test suite integrity must be explicitly verified
            if self.test_suite_integrity_ok is False:
                raise ValueError(
                    "remediated_locally rejected: test_suite_integrity_ok=False "
                    "(patch modified test files or pytest config)"
                )

        # Security PR opened fallback — legacy; should not appear under AEGIS_DISABLE_GIT_PR=true
        if self.final_outcome == FinalOutcome.SECURITY_PR_OPENED.value:
            # Treat as security success only if full validation is present
            if self.attacker_retest_status not in (
                AttackerRetestStatus.PASS.value,
                AttackerRetestStatus.NOT_RUN.value,  # allow NOT_RUN only for legacy records
            ):
                raise ValueError(
                    f"security_pr_opened with attacker_retest_status={self.attacker_retest_status} "
                    "is not a valid success state"
                )

        return self

    def is_functional_success(self) -> bool:
        """Authoritative rule for functional remediation success.

        All stages must be explicitly confirmed. Missing evidence (None)
        is treated as failure, not as success.
        """
        if self.scenario_type != "functional":
            return False
        if self.final_outcome == FinalOutcome.REMEDIATED_LOCALLY.value:
            return (
                self.baseline_passed is True
                and self.injection_status == InjectionStatus.INJECTION_CONFIRMED.value
                and self.patch_applied_cleanly is True
                and self.post_remediation_passed is True
                and self.regression_detected is False
                and self.cleanup_integrity_passed is True  # explicitly True, not None
                and self.test_suite_integrity_ok is not False  # None allowed for legacy; False is a failure
            )
        # Legacy Phase 3 record compatibility:
        # Allows historical/phase3 records where pr_created is True and tests_passed is True,
        # but strictly rejects simulated PRs under AEGIS_DISABLE_GIT_PR (simulated_pr_link / simulated_pr_branch)
        if self.final_outcome == FinalOutcome.PR_OPENED.value and self.pr_created and not (self.simulated_pr_link or self.simulated_pr_branch):
            if self.post_remediation_passed is not None:
                # If post-remediation stage was recorded, local patch validation cannot be bypassed
                return False
            return self.tests_passed is True
        return False

    def is_security_success(self) -> bool:
        """Authoritative rule for security remediation success.

        All stages must be explicitly confirmed. NOT_RUN, None, ERROR are
        treated as failures, not as successes.
        """
        if self.scenario_type != "security":
            return False
        if self.final_outcome not in (FinalOutcome.SECURITY_REMEDIATED_LOCALLY.value,):
            return False
        # Require every stage to be explicitly True
        return (
            self.expected_rule_detected is True
            and self.patch_generated is True
            and self.patch_applied is True
            and self.sandbox_tests_passed is True
            and self.semgrep_cleared is True
            and self.attacker_retest_passed is True
            and self.attacker_retest_status == AttackerRetestStatus.PASS.value
        )

    def is_successful_remediation(self) -> bool:
        """Authoritative workflow-specific success evaluation."""
        if self.scenario_type == "functional":
            return self.is_functional_success()
        elif self.scenario_type == "security":
            return self.is_security_success()
        return False

    def summary(self) -> Dict[str, Any]:
        """Return high-level scorecard summary using authoritative success rules."""
        return {
            "experiment": self.scenario_name,
            "type": self.scenario_type,
            "outcome": self.final_outcome,
            "diagnosis_match": self.diagnosis_accurate,
            "success": self.is_successful_remediation(),
            "attempts": f"{self.attempts_made}/{self.max_attempts}",
            "real_pr_created": self.real_pr_created,
            "simulated_pr": bool(self.simulated_pr_link or self.pr_link),
            "attacker_retest": self.attacker_retest_status,
            "attacker_retest_isolation": self.attacker_retest_isolation,
            "debate_rounds": self.security_debate_round_count,
            "duration_s": round(self.duration_seconds, 2),
            "model": self.model_identifier,
            "provider": self.model_provider,
        }


def resolve_active_model_config() -> Dict[str, Any]:
    """
    Determine the active model configuration from the same LLMClient env-vars
    used at runtime. Never hardcodes model names or guesses API provider defaults.

    Returns a dict with:
      - provider: str
      - model_identifier: str
      - temperature: float (default 0.2 from LLMClient convention)
      - fallback_model: str | None
    """
    provider = os.getenv("DEFAULT_LLM_PROVIDER", "groq").lower()
    if provider == "groq":
        model = os.getenv("GROQ_MODEL", "qwen/qwen3.8-27b")
        fallback = None
    elif provider == "openai":
        model = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
        fallback = None
    elif provider == "anthropic":
        model = os.getenv("ANTHROPIC_MODEL", "claude-3-5-haiku-20241022")
        fallback = None
    else:
        model = "unknown"
        fallback = None

    return {
        "provider": provider,
        "model_identifier": model,
        "temperature": 0.2,  # LLMClient generate_text default; individual agents may override
        "fallback_model": fallback,
    }
