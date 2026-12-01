"""
Controlled Functional Fixture Application for AegisCI Experiments.
Provides isolated services that can be intentionally mutated to produce reproducible failure modes.
"""

from typing import Any, Dict, List, Optional


def get_user_greeting(user: Optional[Dict[str, Any]]) -> str:
    """
    1. Null Input Scenario.
    Format user greeting safely. Expected behavior: Return 'Guest' if user is None or empty.
    """
    if user is None:
        return "Guest"
    name = user.get("name")
    if not name:
        return "Guest"
    role = user.get("role", "member")
    return f"Welcome {name.strip().title()} ({role})"


def extract_user_role(profile: Dict[str, Any]) -> str:
    """
    2. Missing Attribute Scenario.
    Extract role from user profile with safe fallback when key is absent.
    """
    if not isinstance(profile, dict):
        return "guest"
    return profile.get("role", "viewer")


def compute_cart_total(price: float, discount_percent: float) -> float:
    """
    3. Incorrect Return Value Scenario.
    Calculate final cart total after discount. Discount must be between 0 and 100 inclusive.
    """
    if discount_percent < 0 or discount_percent > 100:
        raise ValueError("Discount must be between 0 and 100")
    discount_amount = price * (discount_percent / 100.0)
    return round(price - discount_amount, 2)


def format_order_summary(order_id: int, item_count: int) -> str:
    """
    4. Type Mismatch Scenario.
    Format order summary string safely across types without type concatenation errors.
    """
    return f"Order #{str(order_id)}: {str(item_count)} items"


def validate_discount_rate(rate: float) -> bool:
    """
    5. Boundary Condition Scenario.
    Validate discount rate is within allowable bounds [0, 100] inclusive.
    """
    if rate < 0.0 or rate > 100.0:
        return False
    return True


def parse_numeric_identifier(raw_id: str) -> int:
    """
    6. Exception Handling Scenario.
    Parse numeric identifier safely handling invalid formats without unhandled crashes.
    """
    try:
        val = int(raw_id.strip())
        if val < 0:
            return -1
        return val
    except (ValueError, AttributeError):
        return -1
