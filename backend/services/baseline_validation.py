import os
import platform
import re
import shutil
import tempfile
import time
from typing import Any, Dict, List, Optional

from backend.sandbox.docker_runner import DockerSandbox

# Valid per-test outcome classifications
OUTCOME_PASS = "PASS"
OUTCOME_FAIL = "FAIL"
OUTCOME_PRE_EXISTING_FAILURE = "PRE_EXISTING_FAILURE"
OUTCOME_NEW_REGRESSION = "NEW_REGRESSION"
OUTCOME_NOT_RUN = "NOT_RUN"
OUTCOME_NOT_IMPLEMENTED = "NOT_IMPLEMENTED"
OUTCOME_ENVIRONMENT_ERROR = "ENVIRONMENT_ERROR"

# Overall validation levels
LEVEL_FULL_PASSED = "FULL_VALIDATION_PASSED"
LEVEL_TARGETED_PASSED = "TARGETED_VALIDATION_PASSED_WITH_EXISTING_BASELINE_FAILURES"
LEVEL_FAILED = "VALIDATION_FAILED"
LEVEL_BLOCKED = "VALIDATION_BLOCKED"

_PYTEST_LINE_RE = re.compile(
    r"^([^\s]+::[^\s]+)\s+(PASSED|FAILED|ERROR|SKIPPED|XFAIL|XPASS)\b",
    re.MULTILINE,
)
_SUMMARY_REASON_RE = re.compile(
    r"^(?:FAILED|ERROR)\s+([^\s]+::[^\s]+)(?:\s+-\s+(.*))?$",
    re.MULTILINE,
)


def parse_pytest_verbose_results(output: str) -> Dict[str, Dict[str, Any]]:
    """Parse `pytest -v` output into normalized per-test status & failure reason."""
    per_test: Dict[str, Dict[str, Any]] = {}
    if not output:
        return per_test

    reasons: Dict[str, str] = {}
    for m in _SUMMARY_REASON_RE.finditer(output):
        tid = m.group(1).replace("\\", "/")
        reasons[tid] = (m.group(2) or "").strip()

    for m in _PYTEST_LINE_RE.finditer(output):
        tid = m.group(1).replace("\\", "/")
        raw_status = m.group(2).upper()
        if raw_status in ("PASSED", "XFAIL"):
            norm = OUTCOME_PASS
        elif raw_status == "SKIPPED":
            norm = OUTCOME_NOT_RUN
        elif raw_status == "ERROR":
            norm = OUTCOME_ENVIRONMENT_ERROR
        else:
            norm = OUTCOME_FAIL
        per_test[tid] = {
            "test_name": tid,
            "status": norm,
            "raw_status": raw_status,
            "failure_reason": reasons.get(tid) if norm in (OUTCOME_FAIL, OUTCOME_ENVIRONMENT_ERROR) else None,
        }
    return per_test


def run_baseline_suite(workspace_dir: str, test_rel_path: str, timeout: int = 60) -> Dict[str, Any]:
    """
    Runs the configured test suite against an isolated copy of the unmodified
    `workspace_dir` commit to establish a reproducible validation baseline.
    """
    if not workspace_dir or not os.path.isdir(workspace_dir):
        return {
            "established": False,
            "status": OUTCOME_ENVIRONMENT_ERROR,
            "test_rel_path": test_rel_path,
            "tests_collected": 0,
            "tests_passed_count": 0,
            "tests_failed_count": 0,
            "per_test": {},
            "duration_seconds": 0.0,
            "environment": {"python": platform.python_version()},
            "output": f"Workspace directory unavailable: {workspace_dir}",
        }

    baseline_dir = tempfile.mkdtemp(prefix="aegis_baseline_")
    t0 = time.monotonic()
    try:
        shutil.copytree(
            workspace_dir,
            baseline_dir,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".git", ".env", "venv", ".venv", "__pycache__"),
        )
        sandbox = DockerSandbox()
        res = sandbox.run_command(
            ["pytest", "--color=no", "-v", test_rel_path],
            workspace_dir=baseline_dir,
            timeout=timeout,
        )
        duration = round(time.monotonic() - t0, 3)
        output = res.combined_output or ""

        collected = 0
        m_coll = re.search(r"collected\s+(\d+)\s+items?", output, re.IGNORECASE)
        if m_coll:
            collected = int(m_coll.group(1))

        per_test = parse_pytest_verbose_results(output)
        passed_count = sum(1 for v in per_test.values() if v["status"] == OUTCOME_PASS)
        failed_count = sum(1 for v in per_test.values() if v["status"] in (OUTCOME_FAIL, OUTCOME_ENVIRONMENT_ERROR))

        if res.exit_code == 5 or collected == 0 or not per_test:
            return {
                "established": False,
                "status": OUTCOME_ENVIRONMENT_ERROR if res.exit_code not in (0, 5) else OUTCOME_NOT_RUN,
                "test_rel_path": test_rel_path,
                "tests_collected": collected,
                "tests_passed_count": passed_count,
                "tests_failed_count": failed_count,
                "per_test": per_test,
                "duration_seconds": duration,
                "environment": {"python": platform.python_version()},
                "output": output[:3000],
            }

        return {
            "established": True,
            "status": OUTCOME_PASS if failed_count == 0 else OUTCOME_FAIL,
            "test_rel_path": test_rel_path,
            "tests_collected": collected,
            "tests_passed_count": passed_count,
            "tests_failed_count": failed_count,
            "per_test": per_test,
            "duration_seconds": duration,
            "environment": {"python": platform.python_version()},
            "output": output[:3000],
        }
    finally:
        shutil.rmtree(baseline_dir, ignore_errors=True)


def compare_against_baseline(
    baseline: Optional[Dict[str, Any]],
    candidate: Dict[str, Any],
    target_keywords: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Compares candidate test results against an established baseline and classifies
    every test into PASS, PRE_EXISTING_FAILURE, NEW_REGRESSION, FAIL, NOT_RUN, or ENVIRONMENT_ERROR.
    """
    keywords = [k.lower() for k in (target_keywords or []) if k]

    if not baseline or not baseline.get("established"):
        return {
            "validation_level": LEVEL_BLOCKED,
            "accepted": False,
            "baseline_established": False,
            "baseline_summary": {
                "collected": baseline.get("tests_collected", 0) if baseline else 0,
                "passed": baseline.get("tests_passed_count", 0) if baseline else 0,
                "failed": baseline.get("tests_failed_count", 0) if baseline else 0,
            },
            "candidate_summary": {
                "collected": candidate.get("tests_collected", 0),
                "passed": candidate.get("tests_passed_count", 0),
                "failed": candidate.get("tests_failed_count", 0),
            },
            "pre_existing_failures": [],
            "new_regressions": [],
            "target_tests": [],
            "per_test": [],
            "reason": "Original repository validation baseline could not be established.",
        }

    base_map: Dict[str, Dict[str, Any]] = baseline.get("per_test") or {}
    cand_map: Dict[str, Dict[str, Any]] = candidate.get("per_test") or {}
    all_ids = sorted(set(base_map.keys()) | set(cand_map.keys()))

    pre_existing: List[Dict[str, Any]] = []
    new_regressions: List[Dict[str, Any]] = []
    target_tests: List[Dict[str, Any]] = []
    classified: List[Dict[str, Any]] = []

    for tid in all_ids:
        b_info = base_map.get(tid, {})
        c_info = cand_map.get(tid, {})
        b_stat = b_info.get("status", OUTCOME_NOT_RUN)
        c_stat = c_info.get("status", OUTCOME_NOT_RUN)
        is_target = any(kw in tid.lower() for kw in keywords)

        if c_stat == OUTCOME_PASS:
            outcome = OUTCOME_PASS
        elif c_stat == OUTCOME_NOT_RUN:
            outcome = OUTCOME_NOT_RUN
        elif b_stat in (OUTCOME_FAIL, OUTCOME_ENVIRONMENT_ERROR) and c_stat in (OUTCOME_FAIL, OUTCOME_ENVIRONMENT_ERROR):
            outcome = OUTCOME_PRE_EXISTING_FAILURE
        elif b_stat == OUTCOME_PASS and c_stat in (OUTCOME_FAIL, OUTCOME_ENVIRONMENT_ERROR):
            outcome = OUTCOME_NEW_REGRESSION
        else:
            outcome = OUTCOME_FAIL

        entry = {
            "test_name": tid,
            "baseline_result": b_stat,
            "candidate_result": c_stat,
            "classification": outcome,
            "failure_reason": c_info.get("failure_reason") or b_info.get("failure_reason"),
            "relationship_to_target": "target_specific" if is_target else "unrelated_baseline",
        }
        classified.append(entry)
        if outcome == OUTCOME_PRE_EXISTING_FAILURE:
            pre_existing.append(entry)
        elif outcome in (OUTCOME_NEW_REGRESSION, OUTCOME_FAIL):
            new_regressions.append(entry)
        if is_target:
            target_tests.append(entry)

    target_failed = any(t["classification"] != OUTCOME_PASS for t in target_tests)

    if new_regressions or target_failed:
        level = LEVEL_FAILED
        accepted = False
    elif pre_existing:
        level = LEVEL_TARGETED_PASSED
        accepted = True
    else:
        level = LEVEL_FULL_PASSED
        accepted = True

    return {
        "validation_level": level,
        "accepted": accepted,
        "baseline_established": True,
        "baseline_summary": {
            "collected": baseline.get("tests_collected", len(base_map)),
            "passed": baseline.get("tests_passed_count", 0),
            "failed": baseline.get("tests_failed_count", 0),
        },
        "candidate_summary": {
            "collected": candidate.get("tests_collected", len(cand_map)),
            "passed": candidate.get("tests_passed_count", 0),
            "failed": candidate.get("tests_failed_count", 0),
        },
        "pre_existing_failures": pre_existing,
        "new_regressions": new_regressions,
        "target_tests": target_tests,
        "per_test": classified,
        "reason": (
            "All tests passed."
            if level == LEVEL_FULL_PASSED
            else (
                f"Targeted validation passed with {len(pre_existing)} pre-existing unrelated baseline failure(s) and 0 new regressions."
                if level == LEVEL_TARGETED_PASSED
                else f"Validation failed: {len(new_regressions)} regression/failure(s) detected."
            )
        ),
    }
