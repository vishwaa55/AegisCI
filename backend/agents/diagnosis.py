import json
import logging
import os
import re
from typing import Any, Dict, List
from backend.agents.llm_client import LLMClient
from backend.agents.state import AegisAgentState

logger = logging.getLogger("aegis.diagnosis")


def strip_ansi_codes(text: str) -> str:
    """Strip ANSI escape sequences from terminal and CI output."""
    ansi_regex = re.compile(
        r'''
        \x1b     # ESC
        (?:      # 7-bit C1 Fe
            [@-Z\\-_]
        |        # or [ for CSI, followed by parameter bytes and final byte
            \[
            [0-?]*  # Parameter bytes
            [ -/]*  # Intermediate bytes
            [@-~]   # Final byte
        )
        ''',
        re.VERBOSE
    )
    return ansi_regex.sub('', text)


def preprocess_ci_log(raw_logs: str, max_lines: int = 250, max_chars: int = 8000) -> str:
    """
    Extracts the relevant error/failure block from raw CI logs.
    Avoids sending massive raw logs to LLM.
    """
    clean_text = strip_ansi_codes(raw_logs or "")
    lines = clean_text.splitlines()

    # Look for common test failure and CI runner error section markers
    error_markers = [
        "=== FAILURES ===",
        "=== ERRORS ===",
        "FAILURES",
        "Traceback (most recent call last):",
        "FAILED ",
        "AssertionError",
        "ModuleNotFoundError",
        "ImportError",
        "SyntaxError",
        "TypeError",
        "ValueError",
        "NameError",
        "short test summary info",
        "##[error]",
        "Process completed with exit code",
        "Error:",
        "ERROR:",
        "FATAL:",
        "eslint",
        "flake8",
        "ruff",
    ]

    start_idx = -1
    for i, line in enumerate(lines):
        if any(marker in line for marker in error_markers):
            start_idx = max(0, i - 10)  # include 10 lines of context before
            break

    if start_idx != -1:
        extracted = "\n".join(lines[start_idx:start_idx + max_lines]).strip()
    else:
        # If no specific marker found, take the trailing lines where failures usually appear
        extracted = "\n".join(lines[-max_lines:]).strip()

    if len(extracted) > max_chars:
        extracted = extracted[-max_chars:]
    return extracted


VALID_SYMPTOM_CATEGORIES = [
    "test_assertion_failure",
    "runtime_error",
    "dependency_error",
    "lint_error",
    "flaky_test",
]

VALID_ROOT_CAUSE_CATEGORIES = [
    "null_dereference",
    "missing_key_access",
    "arithmetic_logic_error",
    "type_error",
    "boundary_condition_error",
    "unhandled_exception",
    "dependency_mismatch",
    "configuration_error",
]


def diagnosis_agent(state: AegisAgentState) -> AegisAgentState:
    """
    Diagnosis Agent:
    Preprocesses logs and uses structured LLM output to classify failure,
    separating symptom from underlying root cause, estimating confidence,
    extracting evidence, and identifying affected files.
    """
    incident_id = state.get("incident_id", "unknown")
    raw_logs = state.get("raw_logs", "")
    allowed_targets = state.get("allowed_target_paths") or []

    cleaned_logs = preprocess_ci_log(raw_logs)
    logger.info(f"[{incident_id}] Preprocessed CI logs ({len(raw_logs)} chars -> {len(cleaned_logs)} chars).")

    from backend.services.event_recorder import record_execution_event
    record_execution_event(
        run_id=incident_id,
        event_type="log_preprocessing",
        stage="diagnosis",
        agent="diagnosis",
        title="Log preprocessing complete",
        summary=f"Extracted relevant error frames ({len(cleaned_logs)} chars from {len(raw_logs)} raw chars).",
        status="passed",
        details={"log_excerpt": cleaned_logs}
    )

    record_execution_event(
        run_id=incident_id,
        event_type="diagnosis_started",
        stage="diagnosis",
        agent="diagnosis",
        attempt=state.get("current_attempt", 1),
        title="Root cause diagnosis started",
        summary="Analyzing failure signature, traceback, and relevant source context.",
        status="running",
    )

    allowed_targets_instruction = ""
    if allowed_targets:
        allowed_targets_instruction = (
            f"\nALLOWED TARGET FILES (Hard constraint):\n"
            f"You may ONLY select affected_files from this allowlist:\n"
            + "\n".join(f"- {p}" for p in allowed_targets)
            + "\nDo NOT invent or select files outside this allowlist.\n"
        )

    system_prompt = (
        "You are an expert CI/CD Root Cause Diagnosis Agent for AegisCI.\n"
        "Analyze the provided CI/CD error log and output a JSON object with EXACTLY the following structure:\n"
        "{\n"
        '  "symptom_category": "test_assertion_failure" | "runtime_error" | "dependency_error" | "lint_error" | "flaky_test",\n'
        '  "root_cause_category": "null_dereference" | "missing_key_access" | "arithmetic_logic_error" | "type_error" | "boundary_condition_error" | "unhandled_exception" | "dependency_mismatch" | "configuration_error",\n'
        '  "category": "<matches root_cause_category or symptom_category>",\n'
        '  "confidence": 0.0 to 1.0,\n'
        '  "affected_files": ["exact/relative/path/to/file.py"],\n'
        '  "evidence": "concise explanation and quote of the failing line or error message"\n'
        "}\n\n"
        "RULES:\n"
        "1. 'symptom_category' describes how the failure presented in CI (e.g. test_assertion_failure).\n"
        "2. 'root_cause_category' describes the specific code defect causing the failure.\n"
        "3. 'affected_files' must be a list of relative file paths in the repository that need fixing. Never include test files if the defect is in application source code.\n"
        f"{allowed_targets_instruction}"
        "4. Keep evidence concise and factual. If evidence is insufficient, state uncertainty."
    )

    user_prompt = f"CI Failure Error Logs:\n```\n{cleaned_logs}\n```"

    llm = LLMClient()
    try:
        diagnosis_data = llm.generate_json(system_prompt, user_prompt)
    except Exception as e:
        logger.error(f"[{incident_id}] LLM diagnosis failed: {e}")
        default_affected = allowed_targets[:1] if allowed_targets else ["experiments/functional_fixtures/app/services.py"]
        diagnosis_data = {
            "symptom_category": "test_assertion_failure",
            "root_cause_category": "unhandled_exception",
            "category": "test_assertion_failure",
            "confidence": 0.5,
            "affected_files": default_affected,
            "evidence": f"LLM error fallback: {str(e)}",
        }

    # Normalize symptom and root cause categories
    symptom = diagnosis_data.get("symptom_category", "test_assertion_failure")
    if symptom not in VALID_SYMPTOM_CATEGORIES:
        symptom = "test_assertion_failure"

    root_cause = diagnosis_data.get("root_cause_category")
    if not root_cause or root_cause not in VALID_ROOT_CAUSE_CATEGORIES:
        # Fallback heuristic mapping from evidence / logs if model omitted root_cause_category
        err_lower = (cleaned_logs + " " + str(diagnosis_data.get("evidence", ""))).lower()
        if "attributeerror: 'nonetype'" in err_lower or "is none" in err_lower or "nonetype" in err_lower:
            root_cause = "null_dereference"
        elif "keyerror" in err_lower:
            root_cause = "missing_key_access"
        elif "typeerror" in err_lower or "can only concatenate" in err_lower:
            root_cause = "type_error"
        elif "assert" in err_lower and ("round(" in err_lower or "+" in err_lower or "-" in err_lower):
            root_cause = "arithmetic_logic_error"
        elif "valueerror" in err_lower and "rate" in err_lower:
            root_cause = "boundary_condition_error"
        elif "valueerror" in err_lower or "invalid literal for int" in err_lower:
            root_cause = "unhandled_exception"
        else:
            root_cause = symptom

    # Primary category for backwards compatibility
    category = diagnosis_data.get("category") or root_cause or symptom

    confidence = float(diagnosis_data.get("confidence", 0.8))
    affected_files = diagnosis_data.get("affected_files", [])
    if isinstance(affected_files, str):
        affected_files = [affected_files]
    evidence = diagnosis_data.get("evidence", "")

    # Clean and normalize file paths
    cleaned_affected_files: List[str] = []
    for f in affected_files:
        f_norm = os.path.normpath(f).replace("\\", "/")
        if f_norm.startswith("./"):
            f_norm = f_norm[2:]
        cleaned_affected_files.append(f_norm)

    # Validate against allowed_targets if supplied
    if allowed_targets:
        norm_allowed = [os.path.normpath(t).replace("\\", "/") for t in allowed_targets]
        filtered = [f for f in cleaned_affected_files if f in norm_allowed]
        if filtered:
            cleaned_affected_files = filtered
        else:
            # Check basename matches
            matched = []
            for f in cleaned_affected_files:
                base = os.path.basename(f)
                exact = [t for t in norm_allowed if os.path.basename(t) == base]
                if len(exact) == 1:
                    matched.append(exact[0])
            cleaned_affected_files = matched or norm_allowed[:1]

    # If affected_files is empty, infer from logs or default cleanly
    if not cleaned_affected_files:
        if allowed_targets:
            cleaned_affected_files = [os.path.normpath(allowed_targets[0]).replace("\\", "/")]
        else:
            match = re.search(r'(?:experiments/functional_fixtures/app/|sample-app/)[a-zA-Z0-9_\-\./]+\.py', cleaned_logs)
            if match:
                cleaned_affected_files.append(match.group(0))
            else:
                cleaned_affected_files.append("experiments/functional_fixtures/app/services.py")

    logger.info(
        f"[{incident_id}] Diagnosis completed: root_cause={root_cause}, symptom={symptom}, "
        f"confidence={confidence}, affected_files={cleaned_affected_files}"
    )

    from backend.services.event_recorder import record_execution_event
    record_execution_event(
        run_id=incident_id,
        event_type="diagnosis_completed",
        stage="diagnosis",
        agent="diagnosis",
        attempt=state.get("current_attempt", 1),
        title=f"Diagnosed: {root_cause}",
        summary=f"Identified {root_cause} ({symptom}) with confidence {confidence:.2f}. Affected files: {', '.join(cleaned_affected_files)}",
        status="passed",
        details={
            "root_cause_category": root_cause,
            "symptom_category": symptom,
            "diagnosis_category": category,
            "confidence": confidence,
            "affected_files": cleaned_affected_files,
            "evidence": evidence,
        }
    )

    return {
        **state,
        "cleaned_logs": cleaned_logs,
        "diagnosis_category": category,
        "symptom_category": symptom,
        "root_cause_category": root_cause,
        "diagnosis_confidence": confidence,
        "affected_files": cleaned_affected_files,
        "evidence": evidence,
    }
