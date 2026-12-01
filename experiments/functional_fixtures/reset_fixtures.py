"""
Reset and Failure Injection Harness for Functional Experiments.

Provides automated commands to:
1. Inject a null-check bug (Scenario 1: Null Input)
2. Inject a missing attribute bug (Scenario 2: Missing Attribute)
3. Inject a logic/arithmetic bug (Scenario 3: Incorrect Return Value)
4. Inject a type mismatch bug (Scenario 4: Type Mismatch)
5. Inject a boundary condition bug (Scenario 5: Boundary Condition)
6. Inject an exception handling bug (Scenario 6: Exception Handling)
7. Reset all fixtures back to clean passing baseline
8. Run tests and report output

Phase 4: Updated to match the 6-scenario services.py baseline.
"""

import argparse
import os
import subprocess
import sys
from typing import Optional

# ---------------------------------------------------------------------------
# Phase 4 Baseline: All 6 scenarios, clean passing state
# ---------------------------------------------------------------------------
BASE_SERVICES_CONTENT = '''\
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
'''

SERVICES_FILE = os.path.join(os.path.dirname(__file__), "app", "services.py")


def reset_to_clean(target_file: Optional[str] = None):
    """Restore services.py to its original, fully passing baseline state (all 6 scenarios)."""
    dest = target_file or SERVICES_FILE
    with open(dest, "w", encoding="utf-8") as f:
        f.write(BASE_SERVICES_CONTENT)
    print(f"[RESET] {dest} restored to clean, passing baseline (6 scenarios).")


def reset_target_to_clean(target_file: str):
    """Reset an isolated copy of services.py."""
    reset_to_clean(target_file)


# ---------------------------------------------------------------------------
# Scenario 1: Null Input — missing None guard in get_user_greeting
# ---------------------------------------------------------------------------
def inject_null_check_bug(target_file: Optional[str] = None):
    """Failure Mode 1: Missing null check leading to AttributeError on None user."""
    dest = target_file or SERVICES_FILE
    buggy = BASE_SERVICES_CONTENT.replace(
        '    if user is None:\n        return "Guest"\n',
        '    # BUG: missing null guard — will raise AttributeError on None\n',
    )
    with open(dest, "w", encoding="utf-8") as f:
        f.write(buggy)
    print(f"[INJECTED] Scenario 1: Missing null check in {dest}.")


# ---------------------------------------------------------------------------
# Scenario 2: Missing Attribute — no .get() fallback in extract_user_role
# ---------------------------------------------------------------------------
def inject_missing_attribute_bug(target_file: Optional[str] = None):
    """Failure Mode 2: Direct dict access without fallback; raises KeyError on missing role."""
    dest = target_file or SERVICES_FILE
    buggy = BASE_SERVICES_CONTENT.replace(
        '    return profile.get("role", "viewer")',
        '    return profile["role"]  # BUG: KeyError if "role" key is absent',
    )
    with open(dest, "w", encoding="utf-8") as f:
        f.write(buggy)
    print(f'[INJECTED] Scenario 2: Direct profile["role"] access in {dest}.')


# ---------------------------------------------------------------------------
# Scenario 3: Incorrect Return Value — arithmetic operator inverted
# ---------------------------------------------------------------------------
def inject_logic_bug(target_file: Optional[str] = None):
    """Failure Mode 3: Adds discount amount instead of subtracting → wrong total."""
    dest = target_file or SERVICES_FILE
    buggy = BASE_SERVICES_CONTENT.replace(
        "    return round(price - discount_amount, 2)",
        "    return round(price + discount_amount, 2)  # BUG: adds discount instead of subtracting",
    )
    with open(dest, "w", encoding="utf-8") as f:
        f.write(buggy)
    print(f"[INJECTED] Scenario 3: Inverted operator in {dest}.")


# ---------------------------------------------------------------------------
# Scenario 4: Type Mismatch — string concatenation with int causes TypeError
# ---------------------------------------------------------------------------
def inject_type_mismatch_bug(target_file: Optional[str] = None):
    """Failure Mode 4: String + int concatenation raises TypeError."""
    dest = target_file or SERVICES_FILE
    buggy = BASE_SERVICES_CONTENT.replace(
        '    return f"Order #{str(order_id)}: {str(item_count)} items"',
        '    return "Order #" + order_id + ": " + item_count + " items"'
        '  # BUG: TypeError when order_id/item_count are int',
    )
    with open(dest, "w", encoding="utf-8") as f:
        f.write(buggy)
    print(f"[INJECTED] Scenario 4: String concatenation type mismatch in {dest}.")


# ---------------------------------------------------------------------------
# Scenario 5: Boundary Condition — strict inequality excludes 0.0 and 100.0
# ---------------------------------------------------------------------------
def inject_boundary_bug(target_file: Optional[str] = None):
    """Failure Mode 5: Off-by-one; strict < / > misses the allowed boundary values."""
    dest = target_file or SERVICES_FILE
    buggy = BASE_SERVICES_CONTENT.replace(
        "    if rate < 0.0 or rate > 100.0:",
        "    if rate <= 0.0 or rate >= 100.0:  # BUG: excludes 0.0 and 100.0 (should be allowed)",
    )
    with open(dest, "w", encoding="utf-8") as f:
        f.write(buggy)
    print(f"[INJECTED] Scenario 5: Off-by-one boundary in {dest}.")


# ---------------------------------------------------------------------------
# Scenario 6: Exception Handling — raw int() with no try/except
# ---------------------------------------------------------------------------
def inject_exception_handling_bug(target_file: Optional[str] = None):
    """Failure Mode 6: Unguarded int() raises ValueError/AttributeError on bad input."""
    dest = target_file or SERVICES_FILE
    buggy = BASE_SERVICES_CONTENT.replace(
        """\
    try:
        val = int(raw_id.strip())
        if val < 0:
            return -1
        return val
    except (ValueError, AttributeError):
        return -1""",
        """\
    # BUG: no exception handling — crashes on non-numeric or None input
    val = int(raw_id.strip())
    if val < 0:
        raise ValueError("Identifier must be non-negative")
    return val""",
    )
    with open(dest, "w", encoding="utf-8") as f:
        f.write(buggy)
    print(f"[INJECTED] Scenario 6: Unguarded int() in {dest}.")


def inject_scenario_to_target(target_file: str, scenario_name: str) -> bool:
    """Inject a named failure into an isolated target file."""
    injector = SCENARIO_MAP.get(scenario_name)
    if not injector:
        return False
    injector(target_file=target_file)
    return True


def run_tests() -> int:
    """Run pytest on the fixture test suite and print results."""
    tests_dir = os.path.join(os.path.dirname(__file__), "tests")
    print(f"\n--- Running pytest on {tests_dir} ---")
    res = subprocess.run([sys.executable, "-m", "pytest", "-v", tests_dir], capture_output=False)
    print(f"--- Test Exit Code: {res.returncode} ---")
    return res.returncode


SCENARIO_MAP = {
    "null_input": inject_null_check_bug,
    "missing_attribute": inject_missing_attribute_bug,
    "incorrect_return_value": inject_logic_bug,
    "type_mismatch": inject_type_mismatch_bug,
    "boundary_condition": inject_boundary_bug,
    "exception_handling": inject_exception_handling_bug,
}


def main():
    parser = argparse.ArgumentParser(
        description="Functional Fixtures Failure Injection & Reset Harness (Phase 4)"
    )
    parser.add_argument(
        "--scenario",
        choices=list(SCENARIO_MAP.keys()),
        help="Failure scenario to inject.",
    )
    parser.add_argument("--target", type=str, default=None, help="Path to services.py to modify (default: fixtures services.py)")
    parser.add_argument("--reset", action="store_true", help="Reset services.py to passing baseline.")
    parser.add_argument("--test", action="store_true", help="Run fixture tests after action.")
    parser.add_argument("--list", action="store_true", help="List all available scenarios.")

    args = parser.parse_args()

    if args.list:
        print("Available scenarios:")
        for name in SCENARIO_MAP:
            print(f"  {name}")
        return

    if args.reset or not args.scenario:
        reset_to_clean(args.target)

    if args.scenario:
        injector = SCENARIO_MAP[args.scenario]
        injector(target_file=args.target)

    if args.test:
        run_tests()


if __name__ == "__main__":
    main()
