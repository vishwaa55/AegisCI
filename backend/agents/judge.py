"""
Judge Agent — evaluates Defender A and Defender B proposals and selects the winner.

Applies each candidate patch in an isolated sandbox, re-runs Semgrep, runs
the verified scenario-specific test suite, and executes an attacker retest probe.
Selects the patch only when all validation stages pass:
1. Patch applies cleanly.
2. Verified security tests pass (tests collected > 0, no regressions).
3. Semgrep scan succeeds and clears the target finding.
4. Attacker retest returns status PASS and confirms exploit neutralisation.

Enforces a maximum of 3 remediation rounds before escalating.
Fails closed: missing tools, timeouts, malformed output, or test collection
failures are treated as validation failures, never as successes.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.agents.fix_proposer import validate_patch_guardrails
from backend.agents.llm_client import LLMClient
from backend.agents.reviewer import apply_patch_to_directory, open_draft_pull_request, generate_pr_description
from backend.agents.state import AegisAgentState
from backend.services.event_recorder import record_execution_event
from backend.database import SessionLocal
from backend.models import Incident

logger = logging.getLogger("aegis.judge")

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

# ---------------------------------------------------------------------------
# Scenario Test Mapping
# ---------------------------------------------------------------------------
SECURITY_SCENARIO_TEST_MAPPING = {
    "sql_injection": "experiments/juice_shop/fixtures/test_sql_injection.py",
    "hardcoded_secret": "experiments/juice_shop/fixtures/test_hardcoded_secret.py",
    "path_traversal": "experiments/juice_shop/fixtures/test_path_traversal.py",
    "eval_injection": "experiments/juice_shop/fixtures/test_eval_injection.py",
    "insecure_deserialization": "experiments/juice_shop/fixtures/test_insecure_deserialization.py",
}


def resolve_security_test_path(finding: Dict[str, Any]) -> Optional[str]:
    """
    Deterministically resolves the appropriate test suite relative path for a security finding.
    Returns the relative path under repository/sandbox root, or None if unidentifiable.
    """
    scenario_name = finding.get("scenario_name", "")
    if scenario_name in SECURITY_SCENARIO_TEST_MAPPING:
        return SECURITY_SCENARIO_TEST_MAPPING[scenario_name]

    # Check finding id / rule id / file path keywords
    combined = f"{finding.get('id', '')} {finding.get('rule_id', '')} {finding.get('file_path', '')} {finding.get('cwe', '')}".lower()
    for sname, tpath in SECURITY_SCENARIO_TEST_MAPPING.items():
        if sname in combined:
            return tpath

    file_path = finding.get("file_path", "").replace("\\", "/")
    if "phase4_security_fixtures.py" in file_path:
        return "experiments/juice_shop/fixtures/test_phase4_security_fixtures.py"
    if "vulnerable_services.py" in file_path:
        return "experiments/juice_shop/fixtures/test_vulnerable_services.py"
    if "sample-app" in file_path:
        return "sample-app/tests"

    return None


# ---------------------------------------------------------------------------
# Path Sanitization and Containment Helpers
# ---------------------------------------------------------------------------
def sanitize_workspace_relative_path(repo_root: str, file_path: str) -> Optional[str]:
    """
    Validates and normalizes file_path to be a relative path strictly within repo_root.
    Rejects:
    - Empty or whitespace paths
    - Traversal attempts ('..')
    - Absolute external paths that don't resolve inside repo_root
    - Paths attempting symlink escapes outside repo_root
    Returns the normalized relative path (with forward slashes), or None if invalid.
    """
    if not file_path or not str(file_path).strip():
        return None

    raw_path = str(file_path).strip()
    norm_path = os.path.normpath(raw_path)

    if norm_path.startswith("..") or "/.." in norm_path or "\\.." in norm_path:
        return None

    real_root = os.path.realpath(repo_root)

    if os.path.isabs(norm_path):
        real_target = os.path.realpath(norm_path)
    else:
        real_target = os.path.realpath(os.path.join(real_root, norm_path))

    try:
        common = os.path.commonpath([real_root, real_target])
    except ValueError:
        return None  # Cross-drive on Windows

    if common != real_root:
        return None  # Escapes repo root

    rel = os.path.relpath(real_target, real_root).replace("\\", "/")
    return rel


def validate_sandbox_path_containment(sandbox_dir: str, rel_path: str) -> Optional[str]:
    """
    Ensures that a relative path when joined with sandbox_dir resolves strictly inside sandbox_dir.
    Returns the canonical absolute path inside sandbox, or None if it escapes.
    """
    if not rel_path or not str(rel_path).strip():
        return None
    real_sandbox = os.path.realpath(sandbox_dir)
    target = os.path.realpath(os.path.join(real_sandbox, rel_path))
    try:
        common = os.path.commonpath([real_sandbox, target])
    except ValueError:
        return None
    if common != real_sandbox:
        return None
    return target


# ---------------------------------------------------------------------------
# Structured Semgrep Result Model
# ---------------------------------------------------------------------------
class JudgeSemgrepResult:
    """Structured result of a Semgrep verification scan in Judge validation."""

    SCAN_SUCCESS_WITH_FINDINGS = "SCAN_SUCCESS_WITH_FINDINGS"
    SCAN_SUCCESS_NO_FINDINGS = "SCAN_SUCCESS_NO_FINDINGS"
    SCAN_ERROR = "SCAN_ERROR"
    SCAN_TIMEOUT = "SCAN_TIMEOUT"
    SCAN_INVALID_OUTPUT = "SCAN_INVALID_OUTPUT"
    TARGET_NOT_FOUND = "TARGET_NOT_FOUND"
    SCANNER_NOT_AVAILABLE = "SCANNER_NOT_AVAILABLE"

    def __init__(
        self,
        status: str,
        cleared: bool,
        rule_ids: List[str],
        output_text: str,
        returncode: Optional[int] = None,
        stdout: str = "",
        stderr: str = "",
        duration_seconds: float = 0.0,
        error_message: Optional[str] = None,
    ):
        self.status = status
        self.cleared = cleared
        self.rule_ids = rule_ids
        self.output_text = output_text
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr
        self.duration_seconds = duration_seconds
        self.error_message = error_message

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "cleared": self.cleared,
            "rule_ids": self.rule_ids,
            "output_text": self.output_text[:1500],
            "returncode": self.returncode,
            "duration_seconds": self.duration_seconds,
            "error_message": self.error_message,
        }


def _run_semgrep_on_dir(
    directory: str,
    file_path: str,
    target_rule_id: Optional[str] = None,
    config_path: Optional[str] = None,
) -> JudgeSemgrepResult:
    """
    Run Semgrep on a specific file inside the sandbox directory.
    Fails closed: missing files, missing executable, timeouts, or scan errors
    are NEVER treated as cleared.
    """
    target = validate_sandbox_path_containment(directory, file_path)
    if not target or not os.path.isfile(target):
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.TARGET_NOT_FOUND,
            cleared=False,
            rule_ids=[],
            output_text=f"Target file {file_path} not found in sandbox.",
            error_message=f"Target file {file_path} not found in sandbox.",
        )

    semgrep_exe = shutil.which("semgrep") or shutil.which("pysemgrep")
    if not semgrep_exe:
        venv_semgrep = os.path.join(ROOT_DIR, "venv", "Scripts", "semgrep.exe")
        if os.path.isfile(venv_semgrep):
            semgrep_exe = venv_semgrep

    if not semgrep_exe:
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.SCANNER_NOT_AVAILABLE,
            cleared=False,
            rule_ids=[],
            output_text="Semgrep executable not found.",
            error_message="Semgrep executable not found.",
        )

    if not config_path:
        local_rules = os.path.join(ROOT_DIR, "experiments", "semgrep", "phase4_rules.yaml")
        if not os.path.isfile(local_rules):
            return JudgeSemgrepResult(
                status=JudgeSemgrepResult.SCAN_ERROR,
                cleared=False,
                rule_ids=[],
                output_text=f"MANDATORY local Semgrep rule pack missing: {local_rules}",
                error_message=f"MANDATORY local Semgrep rule pack missing: {local_rules}",
            )
        config_path = local_rules

    t0 = time.monotonic()
    try:
        res = subprocess.run(
            [semgrep_exe, f"--config={config_path}", "--json", target],
            cwd=directory,
            capture_output=True,
            text=True,
            timeout=60,
        )
        duration = round(time.monotonic() - t0, 3)
    except subprocess.TimeoutExpired:
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.SCAN_TIMEOUT,
            cleared=False,
            rule_ids=[],
            output_text="Semgrep scan timed out after 60s.",
            duration_seconds=60.0,
            error_message="Semgrep scan timed out after 60s.",
        )
    except Exception as e:
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.SCAN_ERROR,
            cleared=False,
            rule_ids=[],
            output_text=f"Semgrep execution error: {e}",
            error_message=str(e),
        )

    # Semgrep exits 0 (clean) or 1 (findings); >1 is error
    if res.returncode > 1:
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.SCAN_ERROR,
            cleared=False,
            rule_ids=[],
            returncode=res.returncode,
            stdout=res.stdout,
            stderr=res.stderr,
            output_text=res.stderr or res.stdout,
            duration_seconds=duration,
            error_message=f"Semgrep exited with code {res.returncode}",
        )

    try:
        data = json.loads(res.stdout)
    except Exception as e:
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.SCAN_INVALID_OUTPUT,
            cleared=False,
            rule_ids=[],
            returncode=res.returncode,
            stdout=res.stdout,
            stderr=res.stderr,
            output_text="Failed to parse Semgrep JSON output.",
            duration_seconds=duration,
            error_message=f"Malformed JSON: {e}",
        )

    if "results" not in data:
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.SCAN_INVALID_OUTPUT,
            cleared=False,
            rule_ids=[],
            returncode=res.returncode,
            output_text="'results' key missing from Semgrep output.",
            duration_seconds=duration,
            error_message="'results' key missing from Semgrep output.",
        )

    # Reject scans with unresolved scanner errors — never treat as cleared
    semgrep_errors = data.get("errors", [])
    if semgrep_errors:
        return JudgeSemgrepResult(
            status=JudgeSemgrepResult.SCAN_ERROR,
            cleared=False,
            rule_ids=[],
            returncode=res.returncode,
            stdout=res.stdout,
            stderr=res.stderr,
            output_text=f"Semgrep reported {len(semgrep_errors)} error(s) during scan.",
            duration_seconds=duration,
            error_message=f"Unresolved scanner errors: {str(semgrep_errors[0])[:300]}",
        )

    results = data.get("results", [])
    if target_rule_id:
        rule_matches = [
            r for r in results
            if r.get("check_id") == target_rule_id
            or r.get("check_id", "").endswith("." + target_rule_id)
            or r.get("check_id") == f"experiments.semgrep.{target_rule_id}"
        ]
        cleared = len(rule_matches) == 0
        target_rule_ids = [r.get("check_id", "unknown") for r in rule_matches]
    else:
        rule_matches = results
        cleared = len(results) == 0
        target_rule_ids = [r.get("check_id", "unknown") for r in results]

    status = (
        JudgeSemgrepResult.SCAN_SUCCESS_WITH_FINDINGS if rule_matches
        else JudgeSemgrepResult.SCAN_SUCCESS_NO_FINDINGS
    )

    return JudgeSemgrepResult(
        status=status,
        cleared=cleared,
        rule_ids=target_rule_ids,
        output_text=res.stdout[:1500],
        returncode=res.returncode,
        stdout=res.stdout,
        stderr=res.stderr,
        duration_seconds=duration,
    )


# ---------------------------------------------------------------------------
# Sandbox Test Execution with Collection Verification
# ---------------------------------------------------------------------------
def _run_sandbox_tests(sandbox_dir: str, test_rel_path: str) -> Dict[str, Any]:
    """
    Executes isolated pytest in sandbox directory and parses structured test results.
    Guarantees that 0 collected tests is treated as TESTS_NOT_EXECUTED, not success.
    """
    real_test_file = validate_sandbox_path_containment(sandbox_dir, test_rel_path)
    if not real_test_file or not os.path.exists(real_test_file):
        return {
            "passed": False,
            "status": "TEST_SUITE_NOT_FOUND",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "output": f"Test suite not found in sandbox: {test_rel_path}",
        }

    from backend.sandbox.docker_runner import DockerSandbox
    sandbox = DockerSandbox()
    res = sandbox.run_command(
        ["pytest", "--color=no", "-v", test_rel_path],
        workspace_dir=sandbox_dir,
        timeout=60,
    )

    output = res.combined_output or ""
    collected = 0
    match_coll = re.search(r"collected\s+(\d+)\s+items?", output, re.IGNORECASE)
    if match_coll:
        collected = int(match_coll.group(1))

    passed_count = 0
    match_pass = re.search(r"(\d+)\s+passed", output, re.IGNORECASE)
    if match_pass:
        passed_count = int(match_pass.group(1))

    from backend.services.baseline_validation import parse_pytest_verbose_results
    per_test = parse_pytest_verbose_results(output)
    failed_count = sum(1 for v in per_test.values() if v["status"] in ("FAIL", "ENVIRONMENT_ERROR"))

    # Exit code 5 or 0 collected tests means tests did not run
    if res.exit_code == 5 or collected == 0 or "no tests ran" in output.lower():
        return {
            "passed": False,
            "status": "TESTS_NOT_EXECUTED",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "tests_failed_count": 0,
            "per_test": per_test,
            "output": output[:2000] or "No tests were collected or executed.",
        }

    if res.passed and collected > 0 and passed_count > 0:
        return {
            "passed": True,
            "status": "PASSED",
            "tests_collected": collected,
            "tests_passed_count": passed_count,
            "tests_failed_count": 0,
            "per_test": per_test,
            "output": output[:2000],
        }

    return {
        "passed": False,
        "status": "FAILED",
        "tests_collected": collected,
        "tests_passed_count": passed_count,
        "tests_failed_count": failed_count,
        "per_test": per_test,
        "output": output[:2000],
    }


# ---------------------------------------------------------------------------
# Candidate Validation Engine
# ---------------------------------------------------------------------------
def _apply_and_validate(
    proposal: Dict[str, Any],
    finding: Dict[str, Any],
    incident_id: str,
    workspace_dir: Optional[str] = None,
    baseline_snapshot: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Apply a defender's patch in an isolated sandbox, run tests, Semgrep, and attacker retest.
    Fails closed on missing test suites, empty patches, path traversal, or unverified retests.
    """
    patch_diff = proposal.get("patch_diff", "")
    affected_file = finding.get("file_path", "")

    if not patch_diff or not patch_diff.strip():
        return {
            "applied": False,
            "tests_passed": False,
            "test_status": "EMPTY_PATCH",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "semgrep_cleared": False,
            "semgrep_result": {"status": "TARGET_NOT_FOUND", "cleared": False},
            "regression_detected": True,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "NOT_RUN", "error_or_reason": "Empty patch diff"},
            "test_output": "Empty patch diff.",
            "semgrep_output": "",
            "sandbox_cleanup_verified": True,
        }

    has_external_ws = bool(workspace_dir and os.path.isdir(workspace_dir))
    base_root = workspace_dir if has_external_ws else ROOT_DIR

    # 1. Path sanitization
    rel_affected = sanitize_workspace_relative_path(base_root, affected_file)
    if not rel_affected:
        return {
            "applied": False,
            "tests_passed": False,
            "test_status": "INVALID_PATH",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "semgrep_cleared": False,
            "semgrep_result": {"status": "TARGET_NOT_FOUND", "cleared": False},
            "regression_detected": True,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "NOT_RUN", "error_or_reason": "Invalid or escaping path"},
            "test_output": f"Path '{affected_file}' is invalid or attempts path traversal outside workspace.",
            "semgrep_output": "",
            "sandbox_cleanup_verified": True,
        }

    # 2. Check fixture area containment when running against internal AegisCI repo
    allowed_areas = ("experiments/juice_shop/fixtures/", "sample-app/", "experiments/functional_fixtures/")
    if not has_external_ws and not any(rel_affected.startswith(prefix) for prefix in allowed_areas):
        return {
            "applied": False,
            "tests_passed": False,
            "test_status": "INVALID_PATH",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "semgrep_cleared": False,
            "semgrep_result": {"status": "TARGET_NOT_FOUND", "cleared": False},
            "regression_detected": True,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "NOT_RUN", "error_or_reason": "Target outside allowed fixture areas"},
            "test_output": f"Target path '{rel_affected}' is not in allowed fixture areas.",
            "semgrep_output": "",
            "sandbox_cleanup_verified": True,
        }

    # 3. Resolve test suite path
    test_rel_path = resolve_security_test_path(finding)
    if not test_rel_path and has_external_ws:
        if os.path.isdir(os.path.join(workspace_dir, "tests")):
            test_rel_path = "tests"
    if not test_rel_path:
        return {
            "applied": False,
            "tests_passed": False,
            "test_status": "TEST_SUITE_UNAVAILABLE",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "semgrep_cleared": False,
            "semgrep_result": {"status": "TARGET_NOT_FOUND", "cleared": False},
            "regression_detected": True,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "NOT_RUN", "error_or_reason": "No test suite mapped"},
            "test_output": f"Could not determine verified security test suite for finding '{finding.get('id')}'.",
            "semgrep_output": "",
            "sandbox_cleanup_verified": True,
        }

    # 4. Guardrail check
    guard_ok, guard_err = validate_patch_guardrails(
        patch_diff, [rel_affected] if rel_affected else []
    )
    if not guard_ok:
        return {
            "applied": False,
            "tests_passed": False,
            "test_status": "GUARDRAIL_VIOLATION",
            "tests_collected": 0,
            "tests_passed_count": 0,
            "semgrep_cleared": False,
            "semgrep_result": {"status": "TARGET_NOT_FOUND", "cleared": False},
            "regression_detected": True,
            "attacker_retest_passed": False,
            "attacker_retest": {"status": "NOT_RUN", "error_or_reason": f"Guardrail error: {guard_err}"},
            "test_output": f"Guardrail violation: {guard_err}",
            "semgrep_output": "",
            "sandbox_cleanup_verified": True,
        }

    sandbox_dir = tempfile.mkdtemp(prefix=f"aegis_sec_sandbox_{incident_id}_")
    try:
        if has_external_ws:
            shutil.copytree(
                workspace_dir,
                sandbox_dir,
                dirs_exist_ok=True,
                ignore=shutil.ignore_patterns(".git", ".env", "venv", ".venv", "__pycache__"),
            )
        else:
            # Copy sample-app if relevant
            sample_app_src = os.path.join(ROOT_DIR, "sample-app")
            if os.path.isdir(sample_app_src):
                shutil.copytree(sample_app_src, os.path.join(sandbox_dir, "sample-app"), dirs_exist_ok=True)

            # Copy juice_shop fixtures into sandbox
            juice_fixtures_src = os.path.join(ROOT_DIR, "experiments", "juice_shop", "fixtures")
            if os.path.isdir(juice_fixtures_src):
                juice_fixtures_dst = os.path.join(sandbox_dir, "experiments", "juice_shop", "fixtures")
                os.makedirs(juice_fixtures_dst, exist_ok=True)
                shutil.copytree(juice_fixtures_src, juice_fixtures_dst, dirs_exist_ok=True)

            # Copy pytest.ini
            pytest_ini = os.path.join(ROOT_DIR, "pytest.ini")
            if os.path.exists(pytest_ini):
                shutil.copy(pytest_ini, sandbox_dir)

        # Apply candidate patch
        apply_ok, apply_msg = apply_patch_to_directory(sandbox_dir, patch_diff)
        if not apply_ok:
            cleanup_ok = False
            try:
                shutil.rmtree(sandbox_dir)
                cleanup_ok = not os.path.exists(sandbox_dir)
            except Exception:
                cleanup_ok = False
            return {
                "applied": False,
                "tests_passed": False,
                "test_status": "PATCH_APPLY_FAILED",
                "tests_collected": 0,
                "tests_passed_count": 0,
                "semgrep_cleared": False,
                "semgrep_result": {"status": "TARGET_NOT_FOUND", "cleared": False},
                "regression_detected": True,
                "attacker_retest_passed": False,
                "attacker_retest": {"status": "NOT_RUN", "error_or_reason": apply_msg},
                "test_output": f"Patch apply failed: {apply_msg}",
                "semgrep_output": "",
                "sandbox_cleanup_verified": cleanup_ok,
            }

        # Run sandbox tests
        test_res = _run_sandbox_tests(sandbox_dir, test_rel_path)

        # Baseline-aware comparison when validating against an external repository or explicit baseline
        validation_level = "FULL_VALIDATION_PASSED" if test_res["passed"] else "VALIDATION_FAILED"
        baseline_comparison = None
        effective_tests_passed = test_res["passed"]
        effective_test_status = test_res["status"]
        effective_regression = not test_res["passed"]

        if baseline_snapshot is not None:
            from backend.services.baseline_validation import compare_against_baseline
            target_keywords = []
            if rel_affected:
                stem = os.path.splitext(os.path.basename(rel_affected))[0]
                target_keywords.append(stem.replace("_service", "").replace("_router", ""))
            rule_l = str(finding.get("rule_id") or "").lower()
            if "traversal" in rule_l or "cwe-22" in str(finding.get("cwe") or "").lower():
                target_keywords.extend(["traversal", "export"])
            elif "sql" in rule_l or "cwe-89" in str(finding.get("cwe") or "").lower():
                target_keywords.extend(["sql_injection", "sqli"])

            baseline_comparison = compare_against_baseline(
                baseline_snapshot,
                test_res,
                target_keywords=target_keywords,
            )
            validation_level = baseline_comparison["validation_level"]
            effective_tests_passed = bool(baseline_comparison["accepted"])
            effective_regression = len(baseline_comparison["new_regressions"]) > 0 or not baseline_comparison["accepted"]
            if validation_level == "TARGETED_VALIDATION_PASSED_WITH_EXISTING_BASELINE_FAILURES":
                effective_test_status = "TARGETED_PASSED"
            elif validation_level == "VALIDATION_BLOCKED":
                effective_test_status = "VALIDATION_BLOCKED"

        # Run Semgrep on patched file in sandbox
        semgrep_res = _run_semgrep_on_dir(sandbox_dir, rel_affected, target_rule_id=finding.get("rule_id"))

        # Post-patch attacker retest probe against patched target in disposable sandbox
        retest_scenario = finding.get("scenario_name", "")
        if not retest_scenario:
            finding_str = str(finding).lower()
            scenario_aliases = {
                "sql_injection": ("sql_injection", "sql-injection", "formatted-sql-query", "cwe-89"),
                "path_traversal": ("path_traversal", "path-traversal", "cwe-22"),
                "hardcoded_secret": ("hardcoded_secret", "hardcoded-secret", "detected-jwt-secret", "cwe-798"),
                "eval_injection": ("eval_injection", "eval-injection", "cwe-95"),
                "insecure_deserialization": ("insecure_deserialization", "insecure-deserialization", "cwe-502"),
            }
            for sname, aliases in scenario_aliases.items():
                if any(alias in finding_str for alias in aliases):
                    retest_scenario = sname
                    break

        try:
            from backend.security.attacker_retest import execute_attacker_retest
            retest_res = execute_attacker_retest(sandbox_dir, retest_scenario, rel_affected)
            retest_dict = retest_res.to_dict()
            retest_passed = (retest_res.status == "PASS" and retest_res.scenario_executed is True)
        except Exception as exc:
            retest_dict = {"status": "ERROR", "error_or_reason": str(exc), "scenario_executed": False}
            retest_passed = False

        # Cleanup sandbox without ignore_errors and verify deletion
        cleanup_ok = False
        try:
            shutil.rmtree(sandbox_dir)
            cleanup_ok = not os.path.exists(sandbox_dir)
        except Exception as cleanup_err:
            logger.warning(f"Cleanup error for sandbox {sandbox_dir}: {cleanup_err}")
            cleanup_ok = False

        return {
            "applied": True,
            "tests_passed": effective_tests_passed,
            "test_status": effective_test_status,
            "validation_level": validation_level,
            "baseline_comparison": baseline_comparison,
            "tests_collected": test_res["tests_collected"],
            "tests_passed_count": test_res["tests_passed_count"],
            "semgrep_cleared": semgrep_res.cleared,
            "semgrep_result": semgrep_res.to_dict(),
            "regression_detected": effective_regression,
            "attacker_retest": retest_dict,
            "attacker_retest_passed": retest_passed,
            "test_output": test_res["output"][:1500],
            "semgrep_output": semgrep_res.output_text[:1000],
            "sandbox_cleanup_verified": cleanup_ok,
        }
    finally:
        if os.path.exists(sandbox_dir):
            try:
                shutil.rmtree(sandbox_dir)
            except Exception:
                pass


# ---------------------------------------------------------------------------
# LLM Comparison
# ---------------------------------------------------------------------------
def _llm_compare(
    incident_id: str,
    finding: Dict[str, Any],
    proposal_a: Dict[str, Any],
    proposal_b: Dict[str, Any],
    result_a: Dict[str, Any],
    result_b: Dict[str, Any],
) -> Dict[str, Any]:
    """Ask the LLM to compare both proposals with complete validation evidence."""
    llm = LLMClient()
    system = (
        "You are the Security Judge Agent for AegisCI.\n"
        "Compare two security remediation proposals and select the best one.\n"
        "Output ONLY a JSON object:\n"
        "{\n"
        '  "status": "accepted" | "rejected",\n'
        '  "selected_defender": "defender_a" | "defender_b" | "synthesized",\n'
        '  "rationale": "<explanation>"\n'
        "}\n"
        "If neither proposal is acceptable or any mandatory check failed, set status='rejected' and "
        "selected_defender=null."
    )

    def _fmt(label: str, p: Dict, r: Dict) -> str:
        retest = r.get("attacker_retest") or {}
        sem_res = r.get("semgrep_result") or {}
        return (
            f"{label}:\n"
            f"  Strategy: {p.get('strategy_name', '')}\n"
            f"  Rationale: {p.get('security_rationale', '')}\n"
            f"  Side Effects: {p.get('potential_side_effects', '')}\n"
            f"  Patch Applied: {r.get('applied')}\n"
            f"  Tests Passed: {r.get('tests_passed')} (Status: {r.get('test_status')}, Collected: {r.get('tests_collected')})\n"
            f"  Semgrep Cleared: {r.get('semgrep_cleared')} (Status: {sem_res.get('status')})\n"
            f"  Attacker Retest Status: {retest.get('status')} (Executed: {retest.get('scenario_executed')})\n"
            f"  Regression: {r.get('regression_detected')}\n"
        )

    user = (
        f"Finding: {finding.get('rule_id')} in {finding.get('file_path')}:{finding.get('start_line')}\n"
        f"Message: {finding.get('message', '')}\n\n"
        + _fmt("Defender A", proposal_a, result_a)
        + "\n"
        + _fmt("Defender B", proposal_b, result_b)
        + "\nSelect the best proposal or reject both:"
    )

    try:
        decision = llm.generate_json(system, user)
    except Exception as e:
        logger.error(f"[{incident_id}] Judge LLM comparison failed: {e}")
        # Heuristic fallback: only accept if all mandatory criteria are met
        def is_clean(r: Dict) -> bool:
            retest = r.get("attacker_retest") or {}
            sem = r.get("semgrep_result") or {}
            return (
                r.get("applied") is True
                and r.get("tests_passed") is True
                and r.get("semgrep_cleared") is True
                and sem.get("status") in ("SCAN_SUCCESS_NO_FINDINGS", "SCAN_SUCCESS_WITH_FINDINGS")
                and r.get("attacker_retest_passed") is True
                and retest.get("status") == "PASS"
                and not r.get("regression_detected", True)
            )

        a_clean = is_clean(result_a)
        b_clean = is_clean(result_b)

        if a_clean and not b_clean:
            decision = {"status": "accepted", "selected_defender": "defender_a", "rationale": "Heuristic: A passed all validation checks."}
        elif b_clean and not a_clean:
            decision = {"status": "accepted", "selected_defender": "defender_b", "rationale": "Heuristic: B passed all validation checks."}
        elif a_clean and b_clean:
            decision = {"status": "accepted", "selected_defender": "defender_a", "rationale": "Heuristic: Both passed; A selected."}
        else:
            decision = {"status": "rejected", "selected_defender": None, "rationale": "Neither proposal passed all automated validation checks."}

    return decision


# ---------------------------------------------------------------------------
# Judge Agent Node
# ---------------------------------------------------------------------------
def _candidate_passes_deterministic_gates(res: Dict[str, Any], prop: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Determine whether a candidate proposal satisfies all deterministic sandbox gates."""
    failures = []
    if not prop or not prop.get("patch_diff"):
        failures.append("no patch diff provided")
    if res.get("applied") is not True:
        failures.append("patch was not cleanly applied")
    if res.get("tests_passed") is not True or res.get("tests_collected", 0) == 0:
        failures.append(f"sandbox tests failed (status={res.get('test_status')}, collected={res.get('tests_collected')})")
    s_info = res.get("semgrep_result") or {}
    s_stat = s_info.get("status") if isinstance(s_info, dict) else None
    if res.get("semgrep_cleared") is not True or s_stat not in ("SCAN_SUCCESS_NO_FINDINGS", "SCAN_SUCCESS_WITH_FINDINGS"):
        failures.append(f"Semgrep finding not cleared (status={s_stat}, cleared={res.get('semgrep_cleared')})")
    r_info = res.get("attacker_retest") or {}
    r_stat = r_info.get("status")
    if res.get("attacker_retest_passed") is not True or r_stat != "PASS" or not r_info.get("scenario_executed"):
        failures.append(f"attacker retest did not confirm exploit neutralisation (status={r_stat}, executed={r_info.get('scenario_executed')})")
    if res.get("regression_detected", True):
        failures.append("regression detected")
    return (len(failures) == 0, failures)


def judge_agent(state: AegisAgentState) -> AegisAgentState:
    """
    Judge Agent node.

    1. Validates both defender patches in isolated sandboxes.
    2. Asks the LLM to compare and select the winner based on complete validation evidence.
    3. Overrides LLM acceptance if any deterministic validation check fails.
    4. If accepted: creates draft PR / local remediated state.
    5. If rejected and rounds remain: increments round for another debate cycle.
    6. If max rounds reached: escalates.
    """
    incident_id = state.get("incident_id", "unknown")
    findings = state.get("security_findings", [])
    active_id = state.get("active_finding_id")
    finding = next((f for f in findings if f.get("id") == active_id), findings[0] if findings else None)

    round_number = state.get("security_remediation_round", 1)
    max_rounds = state.get("max_security_rounds", 3)
    proposal_a = state.get("defender_a_proposal") or {}
    proposal_b = state.get("defender_b_proposal") or {}

    logger.info(f"[{incident_id}] Judge Agent evaluating round {round_number}/{max_rounds}...")

    if not finding:
        logger.error(f"[{incident_id}] Judge: no active finding.")
        esc_reason = "Judge: no active security finding available to evaluate."
        record_execution_event(
            run_id=incident_id,
            event_type="escalated",
            stage="resolution",
            agent="judge",
            round_num=round_number,
            status="escalated",
            title="Escalated for human review",
            summary=esc_reason,
            details={
                "rounds": round_number,
                "reason": esc_reason,
                "controller_decision": "escalate",
                "termination_condition": "No active security finding",
            },
            discriminator="no_finding",
        )
        record_execution_event(
            run_id=incident_id,
            event_type="final_outcome",
            stage="resolution",
            agent="judge",
            round_num=round_number,
            status="failed",
            title="Security remediation failed",
            summary=esc_reason,
            details={"outcome": "security_escalated", "notes": esc_reason},
            discriminator="no_finding",
        )
        return {**state, "final_outcome": "security_escalated",
                "summary_notes": "Judge: no finding available."}

    # Validate both proposals in sandboxes against a shared baseline for external workspaces
    ws_dir = state.get("workspace_dir")
    baseline_snapshot = state.get("baseline_validation")
    if baseline_snapshot is None and ws_dir and os.path.isdir(ws_dir):
        test_rel = resolve_security_test_path(finding)
        if not test_rel and os.path.isdir(os.path.join(ws_dir, "tests")):
            test_rel = "tests"
        if test_rel:
            from backend.services.baseline_validation import run_baseline_suite
            baseline_snapshot = run_baseline_suite(ws_dir, test_rel)

    result_a = _apply_and_validate(proposal_a, finding, incident_id, workspace_dir=ws_dir, baseline_snapshot=baseline_snapshot)
    result_b = _apply_and_validate(proposal_b, finding, incident_id, workspace_dir=ws_dir, baseline_snapshot=baseline_snapshot)

    logger.info(
        f"[{incident_id}] Judge results — A: tests={result_a.get('tests_passed')} "
        f"semgrep={result_a.get('semgrep_cleared')} attacker={result_a.get('attacker_retest_passed')} | "
        f"B: tests={result_b.get('tests_passed')} semgrep={result_b.get('semgrep_cleared')} attacker={result_b.get('attacker_retest_passed')}"
    )

    a_passes, a_failures = _candidate_passes_deterministic_gates(result_a, proposal_a)
    b_passes, b_failures = _candidate_passes_deterministic_gates(result_b, proposal_b)

    if not a_passes and not b_passes:
        # Fast path: neither candidate passed automated validation
        logger.info(f"[{incident_id}] Fast deterministic rejection: neither Defender A nor Defender B passed validation gates.")
        selected_id = None
        llm_status = "rejected"
        winning_proposal = {}
        winning_result = {}
        patch_passes_sandbox = False
        rationale = (
            f"Overridden by Judge sandbox policy: Both candidates failed automated validation gates. "
            f"Defender A: {'; '.join(a_failures)}. "
            f"Defender B: {'; '.join(b_failures)}."
        )
    elif a_passes and not b_passes:
        # Fast path: only Defender A passed automated validation
        logger.info(f"[{incident_id}] Fast deterministic selection: Defender A passed all validation gates; Defender B failed.")
        selected_id = "defender_a"
        llm_status = "accepted"
        winning_proposal = proposal_a
        winning_result = result_a
        patch_passes_sandbox = True
        rationale = (
            f"Defender A passed all deterministic validation gates (clean patch application, "
            f"sandbox test passage, Semgrep finding clearance, and attacker exploit neutralisation), "
            f"while Defender B failed ({'; '.join(b_failures)})."
        )
    elif not a_passes and b_passes:
        # Fast path: only Defender B passed automated validation
        logger.info(f"[{incident_id}] Fast deterministic selection: Defender B passed all validation gates; Defender A failed.")
        selected_id = "defender_b"
        llm_status = "accepted"
        winning_proposal = proposal_b
        winning_result = result_b
        patch_passes_sandbox = True
        rationale = (
            f"Defender B passed all deterministic validation gates (clean patch application, "
            f"sandbox test passage, Semgrep finding clearance, and attacker exploit neutralisation), "
            f"while Defender A failed ({'; '.join(a_failures)})."
        )
    else:
        # Both candidates passed all deterministic gates: use LLM comparison to choose best approach
        logger.info(f"[{incident_id}] Both candidates passed deterministic gates. Invoking LLM comparison...")
        llm_decision = _llm_compare(incident_id, finding, proposal_a, proposal_b, result_a, result_b)
        selected_id = llm_decision.get("selected_defender")
        llm_status = llm_decision.get("status", "rejected")
        rationale = llm_decision.get("rationale", "")

        if selected_id == "defender_a":
            winning_proposal = proposal_a
            winning_result = result_a
            patch_passes_sandbox = a_passes
        elif selected_id == "defender_b":
            winning_proposal = proposal_b
            winning_result = result_b
            patch_passes_sandbox = b_passes
        else:
            winning_proposal = {}
            winning_result = {}
            patch_passes_sandbox = False

    validation_evidence = {
        "defender_a": result_a,
        "defender_b": result_b,
    }

    judge_decision = {
        "status": llm_status,
        "selected_defender": selected_id if llm_status == "accepted" else None,
        "selected_patch": winning_proposal.get("patch_diff") if llm_status == "accepted" else None,
        "rationale": rationale,
        "semgrep_verified": winning_result.get("semgrep_cleared", False),
        "tests_verified": winning_result.get("tests_passed", False),
        "attacker_retest_passed": winning_result.get("attacker_retest_passed", False),
        "attacker_retest_result": winning_result.get("attacker_retest"),
        "regression_detected": winning_result.get("regression_detected") if winning_result else None,
        "round_number": round_number,
        "validation_evidence": validation_evidence,
    }

    # Record structured debate round history (Part G)
    debate_history = list(state.get("debate_history", []))
    debate_history.append({
        "round": round_number,
        "selected_defender": selected_id if llm_status == "accepted" else None,
        "judge_status": llm_status,
        "judge_rationale": rationale,
        "defender_a_strategy": proposal_a.get("strategy_name"),
        "defender_b_strategy": proposal_b.get("strategy_name"),
        "defender_a_patch_diff": proposal_a.get("patch_diff"),
        "defender_b_patch_diff": proposal_b.get("patch_diff"),
        "validation_result_a": result_a,
        "validation_result_b": result_b,
    })

    # Emit candidate evaluation events if winning_proposal exists
    if winning_proposal and winning_result:
        record_execution_event(
            run_id=incident_id,
            event_type="candidate_selected",
            stage="judge",
            agent="judge",
            round_num=round_number,
            status="passed",
            title=f"Candidate selected: {selected_id.replace('_', ' ').title() if selected_id else 'None'}",
            summary=f"Selected candidate fix based on security validation: {winning_proposal.get('strategy_name', '')}",
            details={"selected_defender": selected_id, "strategy": winning_proposal.get("strategy_name")}
        )
        record_execution_event(
            run_id=incident_id,
            event_type="patch_applied",
            stage="judge",
            agent="judge",
            round_num=round_number,
            status="passed" if winning_result.get("applied") else "failed",
            title="Candidate patch applied",
            summary="Candidate unified diff applied to isolated sandbox workspace.",
            details={"patch": winning_proposal.get("patch_diff"), "applied": winning_result.get("applied")}
        )
        record_execution_event(
            run_id=incident_id,
            event_type="sandbox_tests",
            stage="judge",
            agent="judge",
            round_num=round_number,
            status="passed" if winning_result.get("tests_passed") else "failed",
            title="Security scenario tests executed",
            summary=f"Isolated pytest execution: {'PASSED' if winning_result.get('tests_passed') else 'FAILED'}. Collected: {winning_result.get('tests_collected')}.",
            details={
                "tests_run": winning_result.get("tests_collected"),
                "tests_passed": winning_result.get("tests_passed_count"),
                "tests_failed": winning_result.get("tests_failed_count"),
                "test_output": winning_result.get("test_output"),
            }
        )
        record_execution_event(
            run_id=incident_id,
            event_type="targeted_semgrep_validation",
            stage="judge",
            agent="judge",
            round_num=round_number,
            status="passed" if winning_result.get("semgrep_cleared") else "failed",
            title="Targeted Semgrep validation scan",
            summary=f"Semgrep finding verification: {'CLEARED' if winning_result.get('semgrep_cleared') else 'FINDING_PERSISTS'}.",
            details={
                "cleared": winning_result.get("semgrep_cleared"),
                "semgrep_output": winning_result.get("semgrep_output"),
            }
        )
        record_execution_event(
            run_id=incident_id,
            event_type="attacker_retest",
            stage="judge",
            agent="judge",
            round_num=round_number,
            status="passed" if winning_result.get("attacker_retest_passed") else "failed",
            title="Attacker exploit retest",
            summary=f"Offensive retest probe: {'NEUTRALIZED (PASS)' if winning_result.get('attacker_retest_passed') else 'EXPLOITABLE (FAIL)'}.",
            details=winning_result.get("attacker_retest", {})
        )
        record_execution_event(
            run_id=incident_id,
            event_type="sandbox_cleanup",
            stage="judge",
            agent="judge",
            round_num=round_number,
            status="passed",
            title="Sandbox cleanup verified",
            summary="Isolated candidate environment securely disposed.",
        )

    deterministic_all_passed = bool(patch_passes_sandbox and winning_result.get("applied") and winning_result.get("tests_passed") and winning_result.get("semgrep_cleared") and winning_result.get("attacker_retest_passed"))
    judge_approved = bool(llm_status == "accepted" and patch_passes_sandbox)

    record_execution_event(
        run_id=incident_id,
        event_type="judge_decision",
        stage="judge",
        agent="judge",
        round_num=round_number,
        status="passed" if judge_approved else "rejected",
        title=f"Judge determination: {'APPROVED' if judge_approved else 'REJECTED'}",
        summary=f"Round {round_number} decision: {rationale[:300]}",
        details={
            "approved": judge_approved,
            "selected_defender": selected_id if llm_status == "accepted" else None,
            "rationale": rationale,
            "validation_evidence": validation_evidence,
            "deterministic_validation": {
                "patch_applied": winning_result.get("applied", False),
                "unit_tests_passed": winning_result.get("tests_passed", False),
                "semgrep_cleared": winning_result.get("semgrep_cleared", False),
                "attacker_retest_passed": winning_result.get("attacker_retest_passed", False),
                "cleanup_verified": winning_result.get("sandbox_cleanup_verified", True),
                "all_satisfied": deterministic_all_passed,
                "validation_level": winning_result.get("validation_level") or result_b.get("validation_level") or result_a.get("validation_level"),
                "baseline_comparison": winning_result.get("baseline_comparison") or result_b.get("baseline_comparison") or result_a.get("baseline_comparison"),
            }
        }
    )

    # ── Accepted: prepare remediation branch & optional draft PR ───────────
    if llm_status == "accepted" and patch_passes_sandbox:
        repo = state.get("repo", "local/AegisCI")
        run_id = state.get("run_id", incident_id)
        branch_name = f"aegisci/{run_id}-security"
        pr_title = f"[Security] Fix {finding.get('rule_id')} in {finding.get('file_path')}"
        pr_desc = (
            f"### AegisCI Automated Security Fix\n\n"
            f"**Finding**: `{finding.get('rule_id')}` — {finding.get('severity')}\n"
            f"**File**: `{finding.get('file_path')}` line {finding.get('start_line')}\n"
            f"**Message**: {finding.get('message', '')}\n\n"
            f"**Selected**: {selected_id}\n"
            f"**Strategy**: {winning_proposal.get('strategy_name', '')}\n"
            f"**Rationale**: {winning_proposal.get('security_rationale', '')}\n\n"
            f"**Judge Decision** (Round {round_number}):\n{rationale}\n\n"
            f"> Human review is mandatory before merging.\n"
        )
        disable_pr = os.getenv("AEGIS_DISABLE_GIT_PR", "true").lower() == "true"
        if disable_pr:
            pr_url = None
            pr_notes = f"Validated patch ready for remediation branch '{branch_name}'."
        else:
            pr_url, pr_notes = open_draft_pull_request(
                repo_name=repo,
                branch_name=branch_name,
                title=pr_title,
                description=pr_desc,
                patch_diff=winning_proposal["patch_diff"],
                incident_id=incident_id,
            )
        logger.info(f"[{incident_id}] Security remediation prepared (PR URL: {pr_url})")

        if pr_url:
            record_execution_event(
                run_id=incident_id,
                event_type="pr_created",
                stage="resolution",
                agent="judge",
                round_num=round_number,
                status="passed",
                title="Draft security pull request created",
                summary=f"Security PR opened at {pr_url}",
                details={"pr_url": pr_url, "pr_branch": branch_name}
            )

        outcome = "security_pr_opened" if pr_url else "security_remediated_locally"

        record_execution_event(
            run_id=incident_id,
            event_type="final_outcome",
            stage="resolution",
            agent="judge",
            round_num=round_number,
            status="completed",
            title="Security remediation completed",
            summary=f"Security fix accepted on round {round_number} ({selected_id}).",
            details={"outcome": outcome, "pr_url": pr_url, "pr_branch": branch_name}
        )

        return {
            **state,
            "current_patch": winning_proposal["patch_diff"],
            "judge_decision": judge_decision,
            "debate_history": debate_history,
            "final_outcome": outcome,
            "pr_link": pr_url,
            "pr_branch": branch_name,
            "summary_notes": (
                f"Security fix accepted (round {round_number}, {selected_id}). "
                f"{pr_notes}"
            ),
        }

    # ── Rejected: retry if rounds remain ─────────────────────────────────
    if round_number < max_rounds:
        next_round = round_number + 1
        logger.info(f"[{incident_id}] Judge rejected — advancing to debate round {next_round}.")
        record_execution_event(
            run_id=incident_id,
            event_type="next_round_started",
            stage="defenders",
            agent="judge",
            round_num=next_round,
            status="retry",
            title=f"Debate round {next_round:02d} initiated",
            summary=f"Advancing to debate round {next_round:02d} with Judge feedback.",
            details={"round": next_round, "judge_feedback": rationale}
        )
        return {
            **state,
            "judge_decision": judge_decision,
            "debate_history": debate_history,
            "security_remediation_round": next_round,
            "summary_notes": f"Round {round_number} rejected: {rationale[:200]}. Retrying.",
        }

    # ── Max rounds exhausted ─────────────────────────────────────────────
    esc_notes = (
        f"Security remediation escalated after {max_rounds} rounds. "
        f"Human review required for {finding.get('rule_id')} in {finding.get('file_path')}."
    )
    logger.error(
        f"[{incident_id}] Security remediation exhausted {max_rounds} rounds without a valid fix. Escalating."
    )
    record_execution_event(
        run_id=incident_id,
        event_type="escalated",
        stage="resolution",
        agent="judge",
        round_num=round_number,
        status="escalated",
        title="Escalated for human review",
        summary=esc_notes,
        details={
            "rounds": max_rounds,
            "finding_id": finding.get("id"),
            "rule_id": finding.get("rule_id"),
            "reason": esc_notes,
            "controller_decision": "escalate",
            "termination_condition": f"Max security rounds ({max_rounds}) exhausted",
            "last_failed_validation": "; ".join(a_failures + b_failures) if (a_failures or b_failures) else None,
            "rejection_rationale": rationale if rationale else None,
            "final_attempt_outcome": f"Round {round_number} rejected",
        }
    )
    record_execution_event(
        run_id=incident_id,
        event_type="final_outcome",
        stage="resolution",
        agent="judge",
        round_num=round_number,
        status="failed",
        title="Security remediation failed",
        summary=esc_notes,
        details={"outcome": "security_escalated", "notes": esc_notes}
    )
    return {
        **state,
        "judge_decision": judge_decision,
        "debate_history": debate_history,
        "final_outcome": "security_escalated",
        "summary_notes": esc_notes,
    }
