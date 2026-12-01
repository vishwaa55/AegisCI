"""
Dedicated Security Regression Tests for SQL Injection (CWE-89).
Scenario: sql_injection -> search_products
"""

import sqlite3
import pytest
from experiments.juice_shop.fixtures.vulnerable_services import search_products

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

class TestSqlInjectionSecurity:
    def test_benign_search_finds_matching_product(self, product_db):
        results = search_products("Orange", db_connection=product_db)
        assert len(results) == 1
        assert results[0]["name"] == "Orange Juice"

    def test_benign_search_returns_empty_for_no_match(self, product_db):
        results = search_products("Pineapple", db_connection=product_db)
        assert len(results) == 0

    def test_sql_injection_payload_does_not_leak_deleted_records(self, product_db):
        # A parameterized query treats the entire injection payload as literal string, matching 0 items
        results = search_products("' OR 1=1 --", db_connection=product_db)
        assert not any(r["name"] == "Deleted Juice" for r in results)

