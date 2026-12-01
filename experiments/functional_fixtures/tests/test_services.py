"""
Unit tests for Functional Fixture Application defining expected correct behavior.
Covers 6 benchmark scenarios:
1. Null input
2. Missing attribute
3. Incorrect return value
4. Type mismatch
5. Boundary condition
6. Exception handling
"""

import pytest
from experiments.functional_fixtures.app.services import (
    get_user_greeting,
    extract_user_role,
    compute_cart_total,
    format_order_summary,
    validate_discount_rate,
    parse_numeric_identifier,
)


# Scenario 1: Null Input
def test_user_greeting_none():
    """Verify greeting handles None user gracefully."""
    assert get_user_greeting(None) == "Guest"


def test_user_greeting_valid():
    """Verify greeting formats valid user data."""
    user = {"name": "alice", "role": "admin"}
    assert get_user_greeting(user) == "Welcome Alice (admin)"


# Scenario 2: Missing Attribute
def test_extract_user_role_present():
    """Verify role extraction when key is present."""
    assert extract_user_role({"username": "alice", "role": "editor"}) == "editor"


def test_extract_user_role_missing():
    """Verify safe fallback to 'viewer' when role attribute is missing."""
    assert extract_user_role({"username": "bob"}) == "viewer"


# Scenario 3: Incorrect Return Value / Arithmetic
def test_compute_cart_total_valid():
    """Verify cart math calculates net price after discount (100 - 10% = 90)."""
    assert compute_cart_total(100.0, 10.0) == 90.0
    assert compute_cart_total(200.0, 25.0) == 150.0


def test_compute_cart_total_invalid():
    """Verify discount validation rejects negative numbers or over 100."""
    with pytest.raises(ValueError):
        compute_cart_total(100.0, -5.0)
    with pytest.raises(ValueError):
        compute_cart_total(100.0, 105.0)


# Scenario 4: Type Mismatch
def test_format_order_summary_types():
    """Verify order summary formatting handles integer inputs without TypeError."""
    assert format_order_summary(101, 3) == "Order #101: 3 items"
    assert format_order_summary("102", "5") == "Order #102: 5 items"


# Scenario 5: Boundary Condition
def test_validate_discount_rate_bounds():
    """Verify boundary conditions for rate validation [0, 100]."""
    assert validate_discount_rate(0.0) is True
    assert validate_discount_rate(100.0) is True
    assert validate_discount_rate(50.0) is True
    assert validate_discount_rate(-0.1) is False
    assert validate_discount_rate(100.1) is False


# Scenario 6: Exception Handling
def test_parse_numeric_identifier_valid():
    """Verify numeric ID parsing for valid positive string."""
    assert parse_numeric_identifier(" 1234 ") == 1234


def test_parse_numeric_identifier_malformed():
    """Verify malformed input returns -1 fallback instead of unhandled crash."""
    assert parse_numeric_identifier("invalid_alpha") == -1
    assert parse_numeric_identifier(None) == -1
