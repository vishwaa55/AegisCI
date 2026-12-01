"""
Attacker Agent — assesses exploitability of a security finding.

Given a Semgrep finding and the affected source code, the agent reasons about
attack vectors, trust boundaries, and constructs a hypothetical exploit
scenario.  It never claims confirmed exploitability without code evidence.
"""

import json
import logging
import os
from typing import Any, Dict

from backend.agents.llm_client import LLMClient
from backend.agents.state import AegisAgentState

logger = logging.getLogger("aegis.attacker")


def attacker_agent(state: AegisAgentState) -> AegisAgentState:
    """
    Attacker Agent node.

    Reads the active security finding from state, reads the affected file,
    and asks the LLM to produce a structured threat assessment.
    """
    incident_id = state.get("incident_id", "unknown")
    findings = state.get("security_findings", [])
    active_id = state.get("active_finding_id")

    from backend.services.event_recorder import record_execution_event

    record_execution_event(
        run_id=incident_id,
        event_type="security_run_started",
        stage="scan",
        agent="security",
        title="Security remediation pipeline initiated",
        summary=f"Starting multi-agent security debate workflow for {state.get('repo', 'target repository')}.",
        status="running",
    )

    finding = next(
        (f for f in findings if f.get("id") == active_id),
        findings[0] if findings else None,
    )

    if not finding:
        logger.warning(f"[{incident_id}] Attacker Agent: no active finding, skipping.")
        return {**state, "attacker_assessment": None}

    rule_id = finding.get("rule_id", "unknown-rule")
    severity = finding.get("severity", "WARNING")
    file_path = finding.get("file_path", "")
    start_line = finding.get("start_line", 1)
    end_line = finding.get("end_line", start_line)
    message = finding.get("message", "")
    code_snippet = finding.get("code_snippet", "")
    cwe = finding.get("cwe", "")
    owasp = finding.get("owasp", "")

    record_execution_event(
        run_id=incident_id,
        event_type="finding_parsed",
        stage="scan",
        agent="semgrep",
        title=f"Static finding: {rule_id}",
        summary=f"Parsed {severity} finding in {file_path}:{start_line} ({cwe or 'CWE-N/A'}).",
        status="passed",
        details={
            "rule_id": rule_id,
            "severity": severity,
            "file_path": file_path,
            "start_line": start_line,
            "end_line": end_line,
            "cwe": cwe,
            "owasp": owasp,
            "message": message,
        }
    )

    # Read actual file content from workspace or repo root to ensure genuine source context
    file_content = ""
    if file_path:
        root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        ws_dir = state.get("workspace_dir")
        candidates = []
        if ws_dir:
            candidates.append(os.path.join(ws_dir, file_path))
        candidates.append(os.path.join(root_dir, file_path))
        candidates.append(file_path)

        for cand in candidates:
            if os.path.isfile(cand):
                try:
                    with open(cand, "r", encoding="utf-8", errors="replace") as f:
                        file_content = f.read()
                    break
                except Exception:
                    pass

    # Extract surrounding code lines if code_snippet is absent or empty
    if not code_snippet and file_content:
        lines = file_content.splitlines()
        s_idx = max(0, start_line - 6)
        e_idx = min(len(lines), end_line + 5)
        code_snippet = "\n".join(f"{i+1:4d} | {lines[i]}" for i in range(s_idx, e_idx))

    logger.info(
        f"[{incident_id}] Attacker Agent assessing finding '{rule_id}' "
        f"in {file_path}:{start_line}"
    )

    system_prompt = (
        "You are an expert offensive security researcher working for AegisCI.\n"
        "Given a static analysis finding and the actual affected source code, produce a "
        "structured threat assessment in JSON.\n\n"
        "Output ONLY a JSON object with this exact schema:\n"
        "{\n"
        '  "exploitability": "unlikely" | "plausible" | "confirmed",\n'
        '  "attack_vector": "<single sentence explaining source-to-sink flow>",\n'
        '  "attacker_controlled_inputs": ["<input1>", "..."],\n'
        '  "trust_boundaries": "<which boundary is crossed>",\n'
        '  "exploit_scenario": "<numbered step-by-step scenario>",\n'
        '  "evidence_vs_assumptions": "<what is confirmed by code vs what is assumed>",\n'
        '  "confidence": 0.0\n'
        "}\n\n"
        "RULES:\n"
        "1. Identify the exact vulnerable expression and explain the source-to-sink flow.\n"
        "2. Identify untrusted inputs and exploit preconditions.\n"
        "3. Distinguish static scanner detection from demonstrated runtime exploitability.\n"
        "4. Only mark exploitability 'confirmed' if the code clearly contains an unfiltered, reachable sink.\n"
        "5. Explicitly state uncertainty when evidence is insufficient.\n"
        "6. Keep each field concise."
    )

    user_prompt = (
        f"Security Finding:\n"
        f"  Rule: {rule_id}\n"
        f"  Severity: {severity}\n"
        f"  File: {file_path}, Line: {start_line} to {end_line}\n"
        f"  Message: {message}\n"
        f"  CWE: {cwe or 'N/A'}   OWASP: {owasp or 'N/A'}\n\n"
        f"Flagged Code Snippet:\n```python\n{code_snippet or '(not available)'}\n```\n\n"
        f"Affected File Source ({file_path}):\n```python\n{file_content[:2500] if file_content else '(could not read file)'}\n```\n\n"
        "Assess the exploitability and describe the threat model:"
    )

    llm = LLMClient()
    try:
        assessment_data = llm.generate_json(system_prompt, user_prompt)
    except Exception as e:
        logger.error(f"[{incident_id}] Attacker LLM call failed: {e}")
        assessment_data = {
            "exploitability": "plausible",
            "attack_vector": f"LLM unavailable — manual review required for {rule_id}",
            "attacker_controlled_inputs": [],
            "trust_boundaries": "unknown",
            "exploit_scenario": f"Could not auto-generate — {str(e)[:200]}",
            "evidence_vs_assumptions": "LLM failure — treat as unconfirmed.",
            "confidence": 0.4,
        }

    assessment_data["finding_id"] = active_id or (findings[0].get("id") if findings else "")
    logger.info(
        f"[{incident_id}] Attacker assessment: exploitability="
        f"{assessment_data.get('exploitability')}, confidence={assessment_data.get('confidence')}"
    )

    record_execution_event(
        run_id=incident_id,
        event_type="attacker_analysis",
        stage="attacker",
        agent="attacker",
        round_num=state.get("security_remediation_round", 1),
        title=f"Exploitability: {assessment_data.get('exploitability', 'unconfirmed').upper()}",
        summary=f"Attack vector: {assessment_data.get('attack_vector', 'Assessed')}",
        status="passed",
        details=assessment_data,
    )

    return {
        **state,
        "attacker_assessment": assessment_data,
    }


# Re-export structured attacker retest
try:
    from backend.security.attacker_retest import execute_attacker_retest, AttackerRetestResult
except ImportError:
    pass


