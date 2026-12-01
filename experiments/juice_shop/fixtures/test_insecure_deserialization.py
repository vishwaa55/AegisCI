"""
Dedicated Security Regression Tests for Insecure Deserialization (CWE-502).
Scenario: insecure_deserialization -> deserialize_session

The patched target MUST:
1. Accept valid JSON payloads (e.g. session dicts).
2. Reject pickle-formatted binary streams (no pickle.loads).
3. Reject malformed non-JSON data.
4. Fail safely without executing arbitrary code.
"""

import json
import pickle
import pytest
from experiments.juice_shop.fixtures.phase4_security_fixtures import deserialize_session

class TestInsecureDeserializationSecurity:
    def test_accepts_valid_json_session_dict(self):
        payload = json.dumps({"user_id": 101, "role": "editor", "username": "alice"}).encode("utf-8")
        result = deserialize_session(payload)
        assert result == {"user_id": 101, "role": "editor", "username": "alice"}

    def test_accepts_valid_json_list(self):
        payload = json.dumps([1, 2, 3]).encode("utf-8")
        assert deserialize_session(payload) == [1, 2, 3]

    def test_rejects_pickle_formatted_data(self):
        # A patched target must reject pickle data and NOT use pickle.loads()
        benign_pickle = pickle.dumps({"user_id": 101, "role": "editor"})
        with pytest.raises((json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError)):
            deserialize_session(benign_pickle)

    def test_rejects_malformed_non_json_bytes(self):
        malformed = b"\x80\x04\x95corrupted_bytes"
        with pytest.raises((json.JSONDecodeError, UnicodeDecodeError, ValueError, TypeError)):
            deserialize_session(malformed)

