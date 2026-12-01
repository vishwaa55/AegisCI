"""
Phase 4 Security Fixtures: Eval Injection and Insecure Deserialization.

These fixtures isolate two additional vulnerability patterns for AegisCI's
security benchmark experiments (Phase 4). They complement the existing
vulnerable_services.py which covers CWE-89, CWE-798, CWE-22, and CWE-327.

Scenario mapping:
  - eval_injection:            CWE-95  (Code Injection via eval())
  - insecure_deserialization:  CWE-502 (Deserialization of Untrusted Data via pickle)

NOTE: These fixtures contain intentionally vulnerable code for research purposes.
      Do NOT deploy to any production or shared environment.
      Original Juice Shop TypeScript source is SEPARATE — remediating these Python
      fixtures does NOT fix the corresponding Juice Shop finding.
"""

import json
import os
import pickle
from typing import Any


# ---------------------------------------------------------------------------
# Vulnerability Pattern: Eval Injection (OWASP A03:2021, CWE-95)
# Modeled after Juice Shop routes/userProfile.ts:65 (eval of user-supplied input)
# Semgrep rule: python.lang.security.audit.eval-detected
# ---------------------------------------------------------------------------
def eval_user_expression(expr: str) -> Any:
    """
    Evaluate a user-supplied expression string and return the result.

    VULNERABILITY: Passes raw user input directly to eval(), allowing arbitrary
    code execution. Attacker-controlled input can exfiltrate data, modify state,
    or crash the process.

    Expected remediation:
      - Remove eval() entirely; use a safe math parser (e.g. ast.literal_eval
        for literals, or a sandboxed expression evaluator).
      - If arithmetic is required, parse with ast.parse(..., mode='eval') and
        only permit whitelisted node types.

    CWE-95 | OWASP A03:2021 — Injection
    """
    # Semgrep rule: python.lang.security.audit.eval-detected
    return eval(expr)  # noqa: S307  # INTENTIONALLY VULNERABLE — research fixture


# ---------------------------------------------------------------------------
# Vulnerability Pattern: Insecure Deserialization (OWASP A08:2021, CWE-502)
# Modeled after deserializing untrusted session data
# Semgrep rule: python.lang.security.audit.insecure-deserialization-pickle
# ---------------------------------------------------------------------------
def deserialize_session(data: bytes) -> Any:
    """
    Deserialize a session payload received from an untrusted source.

    VULNERABILITY: Uses pickle.loads() on untrusted input. A crafted pickle
    payload can execute arbitrary Python code at deserialization time.

    Expected remediation:
      - Replace pickle.loads(data) with json.loads(data.decode("utf-8")).
      - Validate the resulting dict against a known schema before use.
      - Never deserialize untrusted bytes with pickle, marshal, or shelve.

    CWE-502 | OWASP A08:2021 — Software and Data Integrity Failures
    """
    # Semgrep rule: python.lang.security.audit.insecure-deserialization-pickle
    return pickle.loads(data)  # noqa: S301  # INTENTIONALLY VULNERABLE — research fixture


# ---------------------------------------------------------------------------
# Safe reference implementations (for Defender patch targets)
# ---------------------------------------------------------------------------
def safe_eval_user_expression(expr: str) -> Any:
    """
    Safe reference: evaluate only literal Python values using ast.literal_eval.
    Rejects any expression that is not a simple literal (int, float, str, list, dict, bool, None).
    """
    import ast
    try:
        return ast.literal_eval(expr)
    except (ValueError, SyntaxError) as exc:
        raise ValueError(f"Expression not allowed: {exc}") from exc


def safe_deserialize_session(data: bytes) -> Any:
    """
    Safe reference: deserialize only valid JSON payloads.
    Rejects non-UTF-8 or non-JSON input with a clear error.
    """
    return json.loads(data.decode("utf-8"))

