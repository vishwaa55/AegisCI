"""
Tests for vulnerable_services.py fixtures (CWE-89, CWE-798, CWE-22, CWE-327).

These tests verify baseline expected behavior for the service functions
under standard benign inputs, ensuring regression tests pass when candidate
patches preserve legitimate functionality.
"""

import os
import sqlite3
import tempfile
import pytest

from experiments.juice_shop.fixtures.vulnerable_services import (
    search_products,
    verify_auth_token,
    retrieve_public_document,
    hash_user_password,
    STATIC_JWT_SECRET,
)


@pytest.fixture
def product_db():
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE products (id INT, name TEXT, price REAL, description TEXT, deleted INT)")
    cursor.execute("INSERT INTO products VALUES (1, 'Orange Juice', 3.99, 'Fresh citrus', 0)")
    cursor.execute("INSERT INTO products VALUES (2, 'Apple Juice', 2.99, 'Sweet apple', 0)")
    cursor.execute("INSERT INTO products VALUES (3, 'Deleted Juice', 1.99, 'Old juice', 1)")
    conn.commit()
    return conn


class TestSearchProducts:
    def test_search_products_finds_matching_product(self, product_db):
        results = search_products("Orange", db_connection=product_db)
        assert len(results) == 1
        assert results[0]["name"] == "Orange Juice"

    def test_search_products_returns_empty_for_no_match(self, product_db):
        results = search_products("Pineapple", db_connection=product_db)
        assert len(results) == 0


class TestVerifyAuthToken:
    def test_verify_auth_token_with_current_secret(self):
        # Either the static secret or the env var if configured
        secret = os.getenv("JWT_SECRET_KEY") or STATIC_JWT_SECRET
        if secret:
            token = f"{secret}:user123:session"
            assert verify_auth_token(token) is True

    def test_verify_auth_token_rejects_empty_or_invalid(self):
        assert verify_auth_token("") is False
        assert verify_auth_token("invalid_token_without_prefix") is False


class TestRetrievePublicDocument:
    def test_retrieve_public_document_existing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            doc_file = os.path.join(tmpdir, "terms.txt")
            with open(doc_file, "w", encoding="utf-8") as f:
                f.write("Terms of service content")

            content = retrieve_public_document("terms.txt", base_directory=tmpdir)
            assert content == "Terms of service content"

    def test_retrieve_public_document_missing(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            content = retrieve_public_document("nonexistent.txt", base_directory=tmpdir)
            assert content == ""


class TestHashUserPassword:
    def test_hash_user_password_deterministic(self):
        h1 = hash_user_password("secret123", salt="salt1")
        h2 = hash_user_password("secret123", salt="salt1")
        assert h1 == h2
        assert len(h1) == 32  # MD5 hex digest length

