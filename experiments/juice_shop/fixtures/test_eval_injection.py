"""
Dedicated Security Regression Tests for Eval Injection (CWE-95).
Scenario: eval_injection -> eval_user_expression
"""

import pytest
from experiments.juice_shop.fixtures.phase4_security_fixtures import eval_user_expression

class TestEvalInjectionSecurity:
    def test_benign_numeric_literal(self):
        assert eval_user_expression("42") == 42

    def test_benign_list_literal(self):
        assert eval_user_expression("[1, 2, 3]") == [1, 2, 3]

    def test_benign_dict_literal(self):
        assert eval_user_expression('{"key": "value"}') == {"key": "value"}

    def test_code_injection_import_rejected(self):
        with pytest.raises((ValueError, SyntaxError, TypeError, AttributeError, NameError)):
            eval_user_expression("__import__('os').getcwd()")

    def test_arbitrary_function_call_rejected(self):
        with pytest.raises((ValueError, SyntaxError, TypeError, AttributeError, NameError)):
            eval_user_expression("open('secret.txt', 'r')")

