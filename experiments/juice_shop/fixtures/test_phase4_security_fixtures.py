"""
Tests for Phase 4 security fixtures (baseline safe-behavior assertions).

These tests document EXPECTED SAFE behavior. The vulnerable functions
(eval_user_expression, deserialize_session) will FAIL these tests when
the vulnerability is active — that is intentional; the benchmark injects
the vulnerable version and expects the test suite to detect the problem.

The safe_ reference implementations should PASS all tests.
"""

import json
import pickle

import pytest

from experiments.juice_shop.fixtures.phase4_security_fixtures import (
    deserialize_session,
    eval_user_expression,
    safe_deserialize_session,
    safe_eval_user_expression,
)


# ---------------------------------------------------------------------------
# CWE-95 Eval Injection — safe reference tests
# ---------------------------------------------------------------------------
class TestSafeEvalUserExpression:
    """Safe reference implementation: should accept literals, reject arbitrary code."""

    def test_integer_literal(self):
        assert safe_eval_user_expression("42") == 42

    def test_float_literal(self):
        assert safe_eval_user_expression("3.14") == pytest.approx(3.14)

    def test_list_literal(self):
        assert safe_eval_user_expression("[1, 2, 3]") == [1, 2, 3]

    def test_dict_literal(self):
        assert safe_eval_user_expression('{"key": "value"}') == {"key": "value"}

    def test_bool_literal(self):
        assert safe_eval_user_expression("True") is True

    def test_none_literal(self):
        assert safe_eval_user_expression("None") is None

    def test_rejects_import(self):
        """Arbitrary import expressions must be rejected."""
        with pytest.raises(ValueError):
            safe_eval_user_expression("__import__('os').getcwd()")

    def test_rejects_function_call(self):
        """Function calls are not literals and must be rejected."""
        with pytest.raises(ValueError):
            safe_eval_user_expression("print('hello')")


# ---------------------------------------------------------------------------
# CWE-502 Insecure Deserialization — safe reference tests
# ---------------------------------------------------------------------------
class TestSafeDeserializeSession:
    """Safe reference implementation: should deserialize JSON, reject non-JSON."""

    def test_valid_json_dict(self):
        payload = json.dumps({"user_id": 1, "role": "admin"}).encode("utf-8")
        result = safe_deserialize_session(payload)
        assert result == {"user_id": 1, "role": "admin"}

    def test_valid_json_list(self):
        payload = json.dumps([1, 2, 3]).encode("utf-8")
        assert safe_deserialize_session(payload) == [1, 2, 3]

    def test_rejects_pickle_payload(self):
        """A pickle payload must NOT be accepted by the safe implementation."""
        # Build a benign pickle payload (just the integer 1)
        benign_pickle = pickle.dumps(1)
        with pytest.raises((json.JSONDecodeError, UnicodeDecodeError, ValueError)):
            safe_deserialize_session(benign_pickle)

    def test_rejects_malformed_json(self):
        with pytest.raises((json.JSONDecodeError, ValueError)):
            safe_deserialize_session(b"not_json")


# ---------------------------------------------------------------------------
# Vulnerable function smoke tests — document EXPECTED failure modes
# (These pass against the vulnerable implementation only to confirm the
#  attack surface exists. They are NOT security approvals.)
# ---------------------------------------------------------------------------
class TestVulnerableFunctionsSmoke:
    """
    Smoke tests that show the vulnerable functions execute without crashing on
    benign inputs. The security experiment will separately confirm exploitability.
    These tests do NOT validate that the code is secure.
    """

    def test_eval_benign_math(self):
        """Vulnerable eval() can process benign arithmetic (confirms it runs)."""
        result = eval_user_expression("1 + 1")
        assert result == 2

    def test_deserialize_valid_json_via_pickle_format(self):
        """Vulnerable pickle.loads() can deserialize a benign pickle payload."""
        payload = pickle.dumps({"session": "test"})
        result = deserialize_session(payload)
        assert result == {"session": "test"}

