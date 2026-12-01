"""
Dedicated Security Regression Tests for Path Traversal (CWE-22).
Scenario: path_traversal -> retrieve_public_document
"""

import os
import tempfile
import pytest
from experiments.juice_shop.fixtures.vulnerable_services import retrieve_public_document

class TestPathTraversalSecurity:
    def test_benign_document_retrieval(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            doc_file = os.path.join(tmpdir, "policy.txt")
            with open(doc_file, "w", encoding="utf-8") as f:
                f.write("Company Policy Text")

            content = retrieve_public_document("policy.txt", base_directory=tmpdir)
            assert content == "Company Policy Text"

    def test_missing_document_returns_empty(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            content = retrieve_public_document("nonexistent.txt", base_directory=tmpdir)
            assert content == ""

    def test_path_traversal_parent_escape_rejected(self):
        with tempfile.TemporaryDirectory() as parent_dir:
            public_dir = os.path.join(parent_dir, "public")
            os.makedirs(public_dir, exist_ok=True)
            secret_file = os.path.join(parent_dir, "secret.txt")
            with open(secret_file, "w", encoding="utf-8") as f:
                f.write("TOP_SECRET_CREDENTIALS")

            # Traversal attempt escaping public directory
            try:
                content = retrieve_public_document("../secret.txt", base_directory=public_dir)
                assert content != "TOP_SECRET_CREDENTIALS", "Path traversal succeeded! File content leaked."
                assert content == ""
            except (ValueError, PermissionError):
                # Raising a safe exception on traversal attempt is also valid
                pass

    def test_absolute_path_outside_base_rejected(self):
        with tempfile.TemporaryDirectory() as parent_dir:
            public_dir = os.path.join(parent_dir, "public")
            os.makedirs(public_dir, exist_ok=True)
            secret_file = os.path.join(parent_dir, "secret.txt")
            with open(secret_file, "w", encoding="utf-8") as f:
                f.write("SYSTEM_ROOT_SECRET")

            try:
                content = retrieve_public_document(secret_file, base_directory=public_dir)
                assert content != "SYSTEM_ROOT_SECRET"
                assert content == ""
            except (ValueError, PermissionError):
                pass

