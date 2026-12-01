import logging
import os
import re
from typing import Dict, List, Optional, Tuple
from backend.agents.llm_client import LLMClient
from backend.agents.state import AegisAgentState

logger = logging.getLogger("aegis.fix_proposer")

FORBIDDEN_PATTERNS = [
    r"^\.github/",
    r"\.github/workflows/",
    r"\.env",
    r"secrets?",
    r"\.key$",
    r"\.pem$",
    r"id_rsa",
    r"credentials",
]


def extract_files_from_diff(patch_diff: str) -> List[str]:
    """Extract touched file paths from a unified diff."""
    files = set()
    for line in patch_diff.splitlines():
        if line.startswith("--- a/"):
            files.add(line[6:].strip())
        elif line.startswith("+++ b/"):
            files.add(line[6:].strip())
        elif line.startswith("--- "):
            p = line[4:].strip()
            if p.startswith("a/"):
                p = p[2:]
            if p != "/dev/null":
                files.add(p)
        elif line.startswith("+++ "):
            p = line[4:].strip()
            if p.startswith("b/"):
                p = p[2:]
            if p != "/dev/null":
                files.add(p)
    return list(files)


def normalize_patch_target_paths(
    patch_diff: str, allowed_files: List[str]
) -> Tuple[str, List[Tuple[str, str]], Optional[str]]:
    """
    Safely normalizes diff headers to exact canonical relative paths in allowed_files.

    Returns:
      (normalized_diff, list_of_(original_path, normalized_path), error_or_none)

    Rejects:
      - Absolute paths
      - Directory traversal '..'
      - Ambiguous multiple matches
    """
    if not patch_diff or not patch_diff.strip():
        return patch_diff, [], "Diff is empty"

    norm_allowed = [os.path.normpath(f).replace("\\", "/") for f in allowed_files]
    lines = patch_diff.splitlines()
    new_lines = []
    mappings: List[Tuple[str, str]] = []

    for line in lines:
        if line.startswith("--- ") or line.startswith("+++ "):
            prefix = line[:4]
            raw_path = line[4:].strip()
            stripped_path = raw_path
            if stripped_path.startswith("a/") or stripped_path.startswith("b/"):
                sub_prefix = stripped_path[:2]
                stripped_path = stripped_path[2:]
            else:
                sub_prefix = ""

            if stripped_path == "/dev/null":
                new_lines.append(line)
                continue

            # Reject traversal or absolute path
            if os.path.isabs(stripped_path) or ".." in stripped_path:
                return patch_diff, [], f"Rejected unsafe path in diff header: '{stripped_path}'"

            norm_cand = os.path.normpath(stripped_path).replace("\\", "/")

            if norm_cand in norm_allowed:
                new_lines.append(line)
                continue

            # Unambiguous match by basename or suffix
            cand_base = os.path.basename(norm_cand)
            exact_matches = [af for af in norm_allowed if os.path.basename(af) == cand_base or af.endswith(norm_cand)]

            if len(exact_matches) == 1:
                target_af = exact_matches[0]
                replacement_path = f"{sub_prefix}{target_af}" if sub_prefix else target_af
                new_lines.append(f"{prefix}{replacement_path}")
                mappings.append((raw_path, target_af))
            elif len(exact_matches) > 1:
                return patch_diff, [], f"Ambiguous patch target '{norm_cand}' matches multiple allowed targets: {exact_matches}"
            else:
                new_lines.append(line)
        else:
            new_lines.append(line)

    return "\n".join(new_lines), mappings, None


def validate_patch_guardrails(patch_diff: str, allowed_files: List[str]) -> Tuple[bool, Optional[str]]:
    """
    Guardrail Verification:
    1. Reject patches touching CI configuration (.github/, ci.yml).
    2. Reject patches touching secret/credential files (.env, keys).
    3. Reject patches modifying files outside diagnosed affected_files list.
    """
    if not patch_diff or not patch_diff.strip():
        return False, "Patch diff is empty"

    touched_files = extract_files_from_diff(patch_diff)
    if not touched_files:
        # Fallback: check if diff mentions affected file anywhere in header
        for f in allowed_files:
            if f in patch_diff:
                touched_files.append(f)
        if not touched_files:
            return False, "Could not determine touched files from unified diff headers"

    norm_allowed = [os.path.normpath(f).replace("\\", "/").lower() for f in allowed_files]

    for touched in touched_files:
        norm_touched = os.path.normpath(touched).replace("\\", "/").lower()

        # Check forbidden patterns (CI & secrets)
        for pattern in FORBIDDEN_PATTERNS:
            if re.search(pattern, norm_touched, re.IGNORECASE):
                return False, f"Guardrail violation: Patch attempts to modify forbidden/sensitive path '{touched}'"

        # Check if outside diagnosed affected files
        if not any(norm_touched == af or norm_touched.endswith(af) or af.endswith(norm_touched) for af in norm_allowed):
            return False, f"Guardrail violation: Patch modifies '{touched}' which is outside diagnosed files ({allowed_files})"

    return True, None


def clean_diff_markdown(raw_diff: str) -> str:
    """Extract clean unified diff content removing markdown fences and surrounding commentary."""
    if not raw_diff:
        return ""
    diff = raw_diff.strip()
    fence_match = re.search(r"```(?:diff|patch)?\s*\n(.*?)\n```", diff, re.DOTALL)
    if fence_match:
        diff = fence_match.group(1).strip()
    else:
        if diff.startswith("```diff"):
            diff = diff[7:]
        elif diff.startswith("```patch"):
            diff = diff[8:]
        elif diff.startswith("```"):
            diff = diff[3:]
        if diff.endswith("```"):
            diff = diff[:-3]
    header_match = re.search(r"(--- (?:a/|[^\n]+)\n\+\+\+ (?:b/|[^\n]+)\n.*)", diff, re.DOTALL)
    if header_match:
        diff = header_match.group(1).strip()
    return diff.strip()


def fix_proposer_agent(state: AegisAgentState) -> AegisAgentState:
    """
    Fix-Proposer Agent:
    Reads current file contents, retrieves rejection-memory context from ChromaDB,
    invokes LLM to generate a minimal unified diff patch, and applies strict
    guardrail verification against CI tampering and unauthorized edits.
    """
    incident_id = state.get("incident_id", "unknown")
    category = state.get("diagnosis_category", "unknown")
    evidence = state.get("evidence", "")
    affected_files = state.get("affected_files", [])
    current_attempt = state.get("current_attempt", 0) + 1
    previous_test_output = state.get("test_output", "")

    logger.info(f"[{incident_id}] Fix-Proposer Agent generating fix (Attempt {current_attempt})...")

    # ── Rejection-Memory RAG: retrieve past failures ──────────────────────
    rejection_memory_context = ""
    try:
        from backend.memory.rejection_memory import RejectionMemory  # noqa: PLC0415
        mem = RejectionMemory()
        if mem.count() > 0:
            similar = mem.retrieve_similar(
                query_diagnosis=category or "",
                query_evidence=evidence or "",
                top_k=3,
            )
            if similar:
                mem_lines = []
                for entry in similar:
                    meta = entry.get("metadata", {})
                    mem_lines.append(
                        f"- Attempt {meta.get('attempt', '?')} for incident "
                        f"'{meta.get('incident_id', '?')}': "
                        f"Rejected because: {meta.get('rejection_reason', '?')} "
                        f"[distance={entry.get('distance', 0):.3f}]"
                    )
                rejection_memory_context = (
                    "REJECTION MEMORY — the following similar approaches were tried and FAILED.\n"
                    "Do NOT repeat these strategies:\n" + "\n".join(mem_lines)
                )
                logger.info(
                    f"[{incident_id}] Retrieved {len(similar)} rejection-memory entries."
                )
    except Exception as e:
        logger.warning(f"[{incident_id}] Rejection memory retrieval skipped: {e}")

    # Read affected files content from disk (preferring isolated workspace_dir if provided)
    files_content_map: Dict[str, str] = {}
    ws_dir = state.get("workspace_dir")
    for rel_path in affected_files:
        norm_path = os.path.normpath(rel_path)
        target_path = None
        if ws_dir:
            candidate = os.path.join(ws_dir, norm_path)
            if os.path.isfile(candidate):
                target_path = candidate
        if not target_path and os.path.isfile(norm_path):
            target_path = norm_path

        if target_path:
            try:
                with open(target_path, "r", encoding="utf-8") as f:
                    files_content_map[rel_path] = f.read()
            except Exception as e:
                logger.error(f"[{incident_id}] Could not read {rel_path} from {target_path}: {e}")

    # Build prompt context
    files_context = ""
    for path, content in files_content_map.items():
        files_context += f"\n--- File: {path} ---\n{content}\n"

    # Build structured retry feedback from state if present
    attempt_feedback = ""
    retry_fb = state.get("retry_feedback") or {}

    from backend.services.event_recorder import record_execution_event
    if current_attempt > 1:
        record_execution_event(
            run_id=incident_id,
            event_type="retry_started",
            stage="fix_proposer",
            agent="fix_proposer",
            attempt=current_attempt,
            title=f"Retry triggered: Attempt {current_attempt:02d}",
            summary=f"Initiating remediation attempt {current_attempt:02d} incorporating feedback from previous failure.",
            status="retry",
            details={
                "attempt": current_attempt,
                "max_attempts": state.get("max_attempts", 3),
                "retry_feedback": retry_fb,
            }
        )

    if retry_fb:
        attempt_feedback += (
            f"\n--- PREVIOUS ATTEMPT FAILURE FEEDBACK ---\n"
            f"Attempt Number: {retry_fb.get('attempt_number', current_attempt - 1)}\n"
            f"Failure Reason: {retry_fb.get('failure_reason', 'Validation failed')}\n"
        )
        if retry_fb.get("invalid_path"):
            attempt_feedback += f"Invalid Path Attempted: {retry_fb.get('invalid_path')}\n"
        if retry_fb.get("test_output"):
            attempt_feedback += f"Failing Test Output:\n```\n{str(retry_fb.get('test_output'))[:1000]}\n```\n"
        attempt_feedback += "INSTRUCTIONS FOR THIS RETRY: Correct the defect identified above. Avoid repeating the failed patch.\n"
    elif current_attempt > 1 and previous_test_output:
        attempt_feedback = (
            f"\nATTENTION: A previous fix attempt failed with the following test output:\n"
            f"```\n{previous_test_output[:1000]}\n```\n"
            "Please analyze why the previous patch failed and propose an improved solution.\n"
        )

    canonical_headers = "\n".join(f"  --- a/{f}\n  +++ b/{f}" for f in affected_files)

    system_prompt = (
        "You are an expert Autonomous Software Repair Agent for AegisCI.\n"
        "Your task is to fix the software bug diagnosed in the CI/CD pipeline.\n"
        "You MUST generate the fix strictly as a UNIFIED DIFF patch (standard diff format with --- a/file and +++ b/file).\n"
        "CRITICAL RULES:\n"
        "1. Do NOT rewrite the whole file; produce a minimal, surgical unified diff patch.\n"
        "2. Do NOT touch any CI workflow files, test configuration, Dockerfiles, or secrets.\n"
        "3. Only modify the diagnosed affected files. Do NOT weaken or remove tests.\n"
        f"4. The diff headers MUST use the EXACT canonical relative path of the target file:\n{canonical_headers}\n"
        "5. Output ONLY the raw unified diff inside a ```diff code block.\n"
        "6. Ensure line numbers, context lines, and indentation are precise."
    )

    cleaned_logs = state.get("cleaned_logs", "")
    if len(cleaned_logs) > 6000:
        cleaned_logs = cleaned_logs[-6000:]

    rejection_section = f"\n{rejection_memory_context}\n" if rejection_memory_context else ""

    user_prompt = (
        f"Incident ID: {incident_id}\n"
        f"Diagnosis Category: {category}\n"
        f"Diagnosis Evidence:\n{evidence}\n\n"
        f"CI Failure Logs & Traceback:\n```\n{cleaned_logs}\n```\n\n"
        f"Affected File(s) Contents:\n{files_context}\n"
        f"{rejection_section}"
        f"{attempt_feedback}\n"
        "Generate the unified diff patch to resolve the failure:"
    )

    llm = LLMClient()
    raw_response = llm.generate_text(system_prompt, user_prompt, temperature=0.2)
    patch_diff = clean_diff_markdown(raw_response)

    # Safe patch path normalization (Part E2)
    path_mappings = []
    if patch_diff and affected_files:
        norm_diff, mappings, norm_err = normalize_patch_target_paths(patch_diff, affected_files)
        if not norm_err:
            patch_diff = norm_diff
            path_mappings = mappings
            if path_mappings:
                logger.info(f"[{incident_id}] Normalized patch header paths: {path_mappings}")

    # Validate patch with guardrails
    guardrail_passed, guardrail_error = validate_patch_guardrails(patch_diff, affected_files)
    if not guardrail_passed:
        logger.warning(f"[{incident_id}] Fix patch failed guardrail validation: {guardrail_error}")
    else:
        logger.info(f"[{incident_id}] Fix patch successfully passed all safety guardrails.")

    record_execution_event(
        run_id=incident_id,
        event_type="fix_proposed",
        stage="fix_proposer",
        agent="fix_proposer",
        attempt=current_attempt,
        title=f"Remediation patch proposed (Attempt {current_attempt:02d})",
        summary=f"Generated unified diff for {len(affected_files)} file(s). Guardrail: {'PASSED' if guardrail_passed else 'FAILED'}.",
        status="proposed" if guardrail_passed else "rejected",
        details={
            "patch": patch_diff,
            "guardrail_passed": guardrail_passed,
            "guardrail_error": guardrail_error,
            "affected_files": affected_files,
            "path_mappings": path_mappings,
        }
    )

    return {
        **state,
        "current_patch": patch_diff,
        "guardrail_passed": guardrail_passed,
        "guardrail_error": guardrail_error,
        "current_attempt": current_attempt,
        "rejection_memory_context": rejection_memory_context,
        "patch_path_mappings": path_mappings,
    }
