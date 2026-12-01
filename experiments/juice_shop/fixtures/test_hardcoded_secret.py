"""
Dedicated Security Regression Tests for Hardcoded Secret (CWE-798).
Scenario: hardcoded_secret -> verify_auth_token
"""

import os
import pytest
from experiments.juice_shop.fixtures.vulnerable_services import verify_auth_token

class TestHardcodedSecretSecurity:
    def test_configured_environment_secret_accepted(self, monkeypatch):
        test_secret = "test_dynamic_env_secret_998811"
        monkeypatch.setenv("JWT_SECRET_KEY", test_secret)
        token = f"{test_secret}:user123:session"
        assert verify_auth_token(token) is True

    def test_missing_environment_secret_fails_closed(self, monkeypatch):
        monkeypatch.delenv("JWT_SECRET_KEY", raising=False)
        # Without configured secret, authentication must fail closed
        assert verify_auth_token("any_secret:user:session") is False

    def test_rejects_empty_or_malformed_token(self, monkeypatch):
        monkeypatch.setenv("JWT_SECRET_KEY", "active_key")
        assert verify_auth_token("") is False
        assert verify_auth_token("malformed_token_without_separator") is False

    def test_hardcoded_static_secret_rejected_when_not_in_env(self, monkeypatch):
        # A patched implementation must NOT accept the static legacy key unless it is explicitly in env
        monkeypatch.setenv("JWT_SECRET_KEY", "new_secure_key_5544")
        old_static_token = "owasp_juice_shop_jwt_super_secret_signing_key_2026:user:session"
        assert verify_auth_token(old_static_token) is False

