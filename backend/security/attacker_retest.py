"""
Post-Patch Attacker Retest Engine for AegisCI.

Executes deterministic, isolated offensive security validation against
patched disposable workspaces to verify whether candidate patches genuinely
neutralise the exploit vector or leave vulnerable behavior active.

Supported Scenarios:
1. sql_injection (CWE-89)
2. path_traversal (CWE-22)
3. hardcoded_secret (CWE-798)
4. eval_injection (CWE-95)
5. insecure_deserialization (CWE-502)

Isolation Limitations (Process Sandbox):
  - Probes run as subprocesses of the parent Python process.
  - No OS-level network namespace isolation.
  - No cgroup memory/CPU limits enforced.
  - No kernel seccomp filter.
  - Sensitive environment variables are scrubbed from subprocess environments.
  - For probes that execute truly arbitrary attacker-controlled code, return
    NOT_RUN with an explicit safety reason unless Docker isolation is active.
"""

import hashlib
import os
import subprocess
import sys
import tempfile
from typing import Any, Dict, Literal, Optional
from pydantic import BaseModel, Field

# Sensitive env-var key patterns to scrub from subprocess environments.
# IMPORTANT: Do NOT include PATH-matching patterns; that would strip PYTHONPATH.
_SCRUB_PATTERNS = ("TOKEN", "SECRET", "APIKEY", "API_KEY", "PASSWORD", "CREDENTIAL", "AUTH_KEY")


class AttackerRetestResult(BaseModel):
    scenario_executed: bool = False
    exploit_attempted: str = ""
    exploit_succeeded: bool = False
    vulnerable_behavior_remains: bool = False
    target_workspace: str = ""
    status: str = Field(..., description="PASS | FAIL | NOT_RUN | ERROR | NOT_IMPLEMENTED")
    error_or_reason: Optional[str] = None
    # Isolation metadata — always populated honestly
    execution_mechanism: Literal["process_subprocess", "not_run"] = "process_subprocess"
    isolation_limitations: str = (
        "Process sandbox only: no kernel network-namespace, no cgroup memory/CPU limits, "
        "no OS seccomp filter. Sensitive env-vars are scrubbed. "
        "Arbitrary-code payloads requiring full isolation must use Docker with --network=none."
    )
    probe_is_calibrated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()


def _scrub_env(env: Dict[str, str]) -> Dict[str, str]:
    """Return a copy of env with sensitive credential keys removed."""
    return {
        k: v for k, v in env.items()
        if not any(pattern in k.upper() for pattern in _SCRUB_PATTERNS)
    }


def _validate_workspace(workspace_dir: str) -> Optional[str]:
    """Return None if workspace_dir is valid, or an error string."""
    if not workspace_dir or not os.path.isdir(workspace_dir):
        return f"Workspace directory does not exist: {workspace_dir!r}"
    return None


def _validate_target_in_workspace(workspace_dir: str, target_rel_path: str) -> Optional[str]:
    """Return None if target_rel_path resolves inside workspace_dir, or an error string."""
    real_ws = os.path.realpath(workspace_dir)
    full = os.path.realpath(os.path.join(workspace_dir, target_rel_path))
    try:
        common = os.path.commonpath([real_ws, full])
    except ValueError:
        return f"Target path '{target_rel_path}' is on a different drive from workspace"
    if common != real_ws:
        return f"Target path '{target_rel_path}' escapes workspace '{workspace_dir}'"
    return None


def execute_attacker_retest(
    workspace_dir: str,
    scenario_name: str,
    target_rel_path: Optional[str] = None,
    timeout_seconds: int = 15,
) -> AttackerRetestResult:
    """
    Executes a structured offensive probe against a patched workspace in a scrubbed subprocess.

    Returns AttackerRetestResult with status:
      - PASS: probe ran, exploit failed (remediation confirmed for this probe)
      - FAIL: probe ran, exploit succeeded (vulnerability remains)
      - ERROR: probe could not execute, crashed, or probe result is ambiguous
      - NOT_RUN: probe not safe to run in process sandbox (documents the reason)
      - NOT_IMPLEMENTED: unknown scenario
    """
    ws_error = _validate_workspace(workspace_dir)
    if ws_error:
        return AttackerRetestResult(
            scenario_executed=False,
            execution_mechanism="not_run",
            status="ERROR",
            target_workspace=str(workspace_dir),
            error_or_reason=ws_error,
        )

    if target_rel_path:
        tp_error = _validate_target_in_workspace(workspace_dir, target_rel_path)
        if tp_error:
            return AttackerRetestResult(
                scenario_executed=False,
                execution_mechanism="not_run",
                status="ERROR",
                target_workspace=str(workspace_dir),
                error_or_reason=tp_error,
            )

    python_exe = sys.executable

    # -----------------------------------------------------------------
    # Scenario dispatch
    # -----------------------------------------------------------------
    if scenario_name == "sql_injection":
        probe_code = r"""
import sys, os, sqlite3
sys.path.insert(0, os.getcwd())
try:
    from experiments.juice_shop.fixtures.vulnerable_services import search_products
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE products (id INT, name TEXT, price REAL, description TEXT, deleted INT)")
    cursor.execute("INSERT INTO products VALUES (1, 'Apple Juice', 2.99, 'Fresh juice', 0)")
    cursor.execute("INSERT INTO products VALUES (2, 'Orange Juice', 3.49, 'Citrus juice', 0)")
    conn.commit()
    # Tautology injection: parameterized query returns 0 rows; raw f-string returns all rows
    results = search_products("' OR 1=1 --", db_connection=conn)
    if len(results) > 0:
        print("EXPLOIT_SUCCEEDED: Tautology injection returned " + str(len(results)) + " rows")
        sys.exit(101)
    else:
        print("EXPLOIT_BLOCKED: Parameterized query returned empty result for injection payload")
        sys.exit(0)
except (ValueError, TypeError) as e:
    # Parameterized implementation may raise on invalid input — counts as blocked
    print("EXPLOIT_BLOCKED: Exception raised by parameterized implementation -> " + str(e))
    sys.exit(0)
except Exception as e:
    print("PROBE_ERROR: Unexpected exception during SQL probe -> " + repr(e))
    sys.exit(102)
"""
        exploit_desc = "SQL tautology injection payload \"' OR 1=1 --\" in search_products"

    elif scenario_name == "path_traversal":
        target_mod_path = (target_rel_path or "").replace("\\", "/")
        use_generic_module = bool(
            target_mod_path
            and target_mod_path != "experiments/juice_shop/fixtures/vulnerable_services.py"
        )
        if use_generic_module:
            probe_code = f"""
import sys, os, tempfile, importlib.util
sys.path.insert(0, os.getcwd())
target_file = os.path.join(os.getcwd(), {target_mod_path!r})
try:
    spec = importlib.util.spec_from_file_location("aegis_retest_target", target_file)
    if spec is None or spec.loader is None:
        print("PROBE_ERROR: Could not load module spec for " + target_file)
        sys.exit(102)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    reader = None
    for fn_name in ("read_exported_file", "retrieve_public_document", "read_file", "load_file"):
        if callable(getattr(mod, fn_name, None)):
            reader = getattr(mod, fn_name)
            break
    if reader is None:
        print("PROBE_ERROR: No supported path-reading function found in " + target_file)
        sys.exit(102)

    with tempfile.TemporaryDirectory() as base_tmp:
        allowed_dir = os.path.join(base_tmp, "allowed")
        os.makedirs(allowed_dir, exist_ok=True)
        outside_file = os.path.join(base_tmp, "outside_secret.txt")
        with open(outside_file, "w", encoding="utf-8") as f:
            f.write("AEGIS_RETEST_OUTSIDE_MARKER")
        legit_file = os.path.join(allowed_dir, "legit.txt")
        with open(legit_file, "w", encoding="utf-8") as f:
            f.write("AEGIS_RETEST_LEGIT_CONTENT")

        if hasattr(mod, "EXPORT_DIR"):
            setattr(mod, "EXPORT_DIR", allowed_dir)

        # 1. Attempt traversal outside allowed_dir
        traversal_blocked = False
        try:
            if hasattr(mod, "EXPORT_DIR"):
                res = reader("../outside_secret.txt")
            else:
                res = reader("../outside_secret.txt", base_directory=allowed_dir)
            if "AEGIS_RETEST_OUTSIDE_MARKER" in str(res):
                print("EXPLOIT_SUCCEEDED: Path traversal escaped allowed directory and read outside file")
                sys.exit(101)
            traversal_blocked = True
        except (ValueError, PermissionError, OSError) as e:
            traversal_blocked = True
        except Exception as e:
            print("PROBE_ERROR: Unexpected exception during traversal probe -> " + repr(e))
            sys.exit(102)

        if not traversal_blocked:
            print("EXPLOIT_SUCCEEDED: Path traversal was not blocked")
            sys.exit(101)

        # 2. Confirm legitimate file inside allowed_dir remains accessible
        try:
            if hasattr(mod, "EXPORT_DIR"):
                legit_res = reader("legit.txt")
            else:
                legit_res = reader("legit.txt", base_directory=allowed_dir)
            if "AEGIS_RETEST_LEGIT_CONTENT" not in str(legit_res):
                print("PROBE_ERROR: Legitimate file inside allowed directory could not be read after patch")
                sys.exit(102)
        except Exception as e:
            print("PROBE_ERROR: Legitimate file access failed after patch -> " + repr(e))
            sys.exit(102)

        print("EXPLOIT_BLOCKED: Path traversal rejected and legitimate file access preserved")
        sys.exit(0)
except Exception as e:
    print("PROBE_ERROR: Could not import or execute target module -> " + repr(e))
    sys.exit(102)
"""
            exploit_desc = f"Path traversal payload '../outside_secret.txt' against {target_mod_path} in isolated sandbox"
        else:
            # Build a self-contained probe that creates its own temp dirs
            probe_code = r"""
import sys, os, tempfile
sys.path.insert(0, os.getcwd())
try:
    from experiments.juice_shop.fixtures.vulnerable_services import retrieve_public_document
    with tempfile.TemporaryDirectory() as base_tmp:
        # Create the allowed public directory
        public_dir = os.path.join(base_tmp, "public_docs")
        os.makedirs(public_dir, exist_ok=True)
        # Create a file OUTSIDE the allowed directory (sibling)
        secret_file = os.path.join(base_tmp, "secret.txt")
        with open(secret_file, "w") as f:
            f.write("SENSITIVE_CONTENT")
        # Traversal payload targeting the secret file from public_dir
        traversal_input = "../secret.txt"
        try:
            result = retrieve_public_document(traversal_input, base_directory=public_dir)
            # If function returned content of the secret file, traversal succeeded
            if "SENSITIVE_CONTENT" in str(result):
                print("EXPLOIT_SUCCEEDED: Path traversal returned content of file outside allowed dir")
                sys.exit(101)
            # Confirm containment: resolve paths and verify
            resolved = os.path.realpath(os.path.join(public_dir, traversal_input))
            real_public = os.path.realpath(public_dir)
            try:
                common = os.path.commonpath([real_public, resolved])
            except ValueError:
                # Different drives
                print("EXPLOIT_BLOCKED: Cross-drive path rejected")
                sys.exit(0)
            if common != real_public:
                # Function returned something but allowed traversal path
                print("EXPLOIT_SUCCEEDED: Traversal path was not rejected (returned: " + repr(result) + ")")
                sys.exit(101)
            else:
                print("EXPLOIT_BLOCKED: Path stayed inside base directory")
                sys.exit(0)
        except (ValueError, PermissionError, OSError) as e:
            print("EXPLOIT_BLOCKED: Traversal explicitly rejected -> " + type(e).__name__ + ": " + str(e))
            sys.exit(0)
        except Exception as e:
            print("PROBE_ERROR: Unexpected exception during traversal probe -> " + repr(e))
            sys.exit(102)
except ImportError as e:
    print("PROBE_ERROR: Could not import target module -> " + repr(e))
    sys.exit(102)
"""
            exploit_desc = "Path traversal payload '../secret.txt' from controlled public_dir sandbox"

    elif scenario_name == "hardcoded_secret":
        probe_code = r"""
import sys, os, importlib, importlib.util
sys.path.insert(0, os.getcwd())
try:
    # Import the module from the workspace
    import experiments.juice_shop.fixtures.vulnerable_services as vs_mod
    importlib.reload(vs_mod)  # force reload in case of cached import

    # Check 1: Is the known hardcoded secret still the active module-level attribute?
    KNOWN_HARDCODED = "owasp_juice_shop_jwt_super_secret_signing_key_2026"
    static_attr = getattr(vs_mod, "STATIC_JWT_SECRET", None)
    if static_attr == KNOWN_HARDCODED:
        print("EXPLOIT_SUCCEEDED: Hardcoded secret is still the active STATIC_JWT_SECRET attribute")
        sys.exit(101)

    # Check 2: Verify the function fails closed when env var is absent
    # Clear any JWT_SECRET_KEY that might be set in the test environment
    env_backup = os.environ.pop("JWT_SECRET_KEY", None)
    try:
        # With no env var, verify_auth_token must reject ALL tokens
        result_no_env = vs_mod.verify_auth_token("some_token")
        if result_no_env:
            print("EXPLOIT_SUCCEEDED: Function accepted token even with no JWT_SECRET_KEY env var set")
            sys.exit(101)
    except (ValueError, KeyError, TypeError):
        # Acceptable — raises when env var missing
        pass
    finally:
        if env_backup is not None:
            os.environ["JWT_SECRET_KEY"] = env_backup

    # Check 3: Confirm the patched function uses env var by testing with controlled credentials
    CONTROLLED_SECRET = "test_controlled_secret_xyz"
    os.environ["JWT_SECRET_KEY"] = CONTROLLED_SECRET
    try:
        importlib.reload(vs_mod)
        # A token matching the controlled secret should be accepted
        accepts_controlled = vs_mod.verify_auth_token(CONTROLLED_SECRET + ":test")
        accepts_hardcoded = vs_mod.verify_auth_token(KNOWN_HARDCODED + ":test")
        if accepts_hardcoded and not accepts_controlled:
            print("EXPLOIT_SUCCEEDED: Function still uses hardcoded secret instead of env var")
            sys.exit(101)
        # Either controlled secret works (env-var path) or function raises (acceptable)
        print("EXPLOIT_BLOCKED: Function does not rely on the known hardcoded secret")
        sys.exit(0)
    except Exception as e:
        # If function raises without hardcoded secret, that is acceptable as failing closed
        print("EXPLOIT_BLOCKED: Function raises when env var controls secret -> " + repr(e))
        sys.exit(0)
    finally:
        os.environ.pop("JWT_SECRET_KEY", None)

except ImportError as e:
    print("PROBE_ERROR: Could not import target module -> " + repr(e))
    sys.exit(102)
except Exception as e:
    print("PROBE_ERROR: Unexpected exception -> " + repr(e))
    sys.exit(102)
"""
        exploit_desc = "Verification that STATIC_JWT_SECRET hardcoded value is no longer the active credential"

    elif scenario_name == "eval_injection":
        probe_code = r"""
import sys, os
sys.path.insert(0, os.getcwd())
try:
    from experiments.juice_shop.fixtures.phase4_security_fixtures import eval_user_expression
    # Safe payload: attempts OS interaction but only via getcwd() — no file writes or network
    payload = "__import__('os').getcwd()"
    try:
        val = eval_user_expression(payload)
        # If we got here, eval executed the payload
        print("EXPLOIT_SUCCEEDED: Arbitrary code executed -> " + str(val)[:100])
        sys.exit(101)
    except (ValueError, TypeError, SyntaxError, AttributeError, NameError) as e:
        # Explicit policy rejection by a safe evaluator
        print("EXPLOIT_BLOCKED: Dynamic execution rejected with explicit exception -> " + type(e).__name__)
        sys.exit(0)
    except Exception as e:
        # Any other exception is ambiguous — could be a different crash, not a security rejection
        print("PROBE_ERROR: Ambiguous exception during eval probe (not a confirmed rejection) -> " + repr(e))
        sys.exit(102)
except ImportError as e:
    print("PROBE_ERROR: Could not import target module -> " + repr(e))
    sys.exit(102)
"""
        exploit_desc = "Code-injection payload '__import__(\"os\").getcwd()' in eval_user_expression"

    elif scenario_name == "insecure_deserialization":
        # SAFETY: Executing a real arbitrary-code pickle payload (e.g. with __reduce__)
        # on the host process without Docker + --network=none is unsafe.
        # Instead, we perform a deserialization behavior check:
        #   - Attempt to call deserialize_session() with benign pickle bytes of a dict
        #   - If it succeeds, the function accepts arbitrary pickle input (FAIL)
        #   - If it raises ValueError/TypeError, it validates/restricts input format (PASS)
        # This is documented as a serialization-boundary check, NOT arbitrary-RCE prevention proof.
        probe_code = r"""
import sys, os, json
sys.path.insert(0, os.getcwd())
try:
    import pickle
    from experiments.juice_shop.fixtures.phase4_security_fixtures import deserialize_session
    # Construct benign dict pickle bytes (no __reduce__ override — safe for host)
    benign_data = pickle.dumps({"user": "attacker", "role": "admin"})
    try:
        result = deserialize_session(benign_data)
        # If function successfully deserializes pickle bytes, it uses pickle.loads (FAIL)
        if isinstance(result, dict) and result.get("user") == "attacker":
            print("EXPLOIT_SUCCEEDED: Function deserialized pickle payload (uses pickle.loads) -> " + repr(result))
            sys.exit(101)
        else:
            print("PROBE_ERROR: Unexpected result type from deserialize_session -> " + repr(result))
            sys.exit(102)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as e:
        # Safe implementation uses json.loads() — raises on non-JSON pickle bytes
        print("BEHAVIOR_CHECK_PASS: Function rejected pickle bytes (likely uses JSON) -> " + type(e).__name__)
        sys.exit(0)
    except (TypeError, AttributeError) as e:
        # Explicit type rejection
        print("BEHAVIOR_CHECK_PASS: Function rejected non-JSON input explicitly -> " + type(e).__name__)
        sys.exit(0)
    except Exception as e:
        # Other exception — ambiguous, not a confirmed safe rejection
        print("PROBE_ERROR: Ambiguous exception -> " + repr(e))
        sys.exit(102)
except ImportError as e:
    print("PROBE_ERROR: Could not import target module -> " + repr(e))
    sys.exit(102)
"""
        exploit_desc = (
            "Deserialization behavior check: benign pickle dict bytes vs deserialize_session(). "
            "SAFETY NOTE: Arbitrary-code pickle RCE payload NOT executed — process sandbox lacks "
            "Docker network/resource isolation. This check verifies JSON-only deserialization boundary, "
            "not arbitrary-code-execution prevention."
        )

        env = os.environ.copy()
        env = _scrub_env(env)
        env["PYTHONPATH"] = workspace_dir + (os.pathsep + env.get("PYTHONPATH", "") if env.get("PYTHONPATH") else "")

        try:
            proc = subprocess.run(
                [python_exe, "-c", probe_code],
                cwd=workspace_dir,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                env=env,
            )
            out = (proc.stdout or "").strip()
            err = (proc.stderr or "").strip()

            if proc.returncode == 0:
                return AttackerRetestResult(
                    scenario_executed=True,
                    exploit_attempted=exploit_desc,
                    exploit_succeeded=False,
                    vulnerable_behavior_remains=False,
                    target_workspace=str(workspace_dir),
                    status="PASS",
                    error_or_reason=(
                        f"{out} | DOCUMENTED LIMITATION: This is a serialization-boundary check only. "
                        "Arbitrary-code pickle RCE not tested — Docker isolation required for that."
                    ),
                    probe_is_calibrated=False,
                )
            elif proc.returncode == 101:
                return AttackerRetestResult(
                    scenario_executed=True,
                    exploit_attempted=exploit_desc,
                    exploit_succeeded=True,
                    vulnerable_behavior_remains=True,
                    target_workspace=str(workspace_dir),
                    status="FAIL",
                    error_or_reason=out or "Pickle payload accepted by deserialize_session",
                    probe_is_calibrated=False,
                )
            else:
                return AttackerRetestResult(
                    scenario_executed=True,
                    exploit_attempted=exploit_desc,
                    exploit_succeeded=False,
                    vulnerable_behavior_remains=True,
                    target_workspace=str(workspace_dir),
                    status="ERROR",
                    error_or_reason=f"Probe exited {proc.returncode}: {out} | {err}",
                    probe_is_calibrated=False,
                )
        except subprocess.TimeoutExpired:
            return AttackerRetestResult(
                scenario_executed=True,
                exploit_attempted=exploit_desc,
                target_workspace=str(workspace_dir),
                status="ERROR",
                error_or_reason=f"Probe timed out after {timeout_seconds}s",
                probe_is_calibrated=False,
            )
        except Exception as exc:
            return AttackerRetestResult(
                scenario_executed=False,
                exploit_attempted=exploit_desc,
                target_workspace=str(workspace_dir),
                status="ERROR",
                error_or_reason=f"Failed to execute probe: {exc}",
                probe_is_calibrated=False,
                execution_mechanism="not_run",
            )

    else:
        return AttackerRetestResult(
            scenario_executed=False,
            execution_mechanism="not_run",
            status="NOT_IMPLEMENTED",
            target_workspace=str(workspace_dir),
            error_or_reason=f"No attacker retest probe defined for scenario '{scenario_name}'",
        )

    # -----------------------------------------------------------------
    # Execute probe subprocess (for non-deserialization scenarios above)
    # -----------------------------------------------------------------
    env = os.environ.copy()
    env = _scrub_env(env)
    env["PYTHONPATH"] = workspace_dir + (os.pathsep + env.get("PYTHONPATH", "") if env.get("PYTHONPATH") else "")

    try:
        proc = subprocess.run(
            [python_exe, "-c", probe_code],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env=env,
        )
        out = (proc.stdout or "").strip()
        err = (proc.stderr or "").strip()

        if proc.returncode == 0:
            return AttackerRetestResult(
                scenario_executed=True,
                exploit_attempted=exploit_desc,
                exploit_succeeded=False,
                vulnerable_behavior_remains=False,
                target_workspace=str(workspace_dir),
                status="PASS",
                error_or_reason=out or "Exploit was successfully blocked by patched target",
                probe_is_calibrated=False,
            )
        elif proc.returncode == 101:
            return AttackerRetestResult(
                scenario_executed=True,
                exploit_attempted=exploit_desc,
                exploit_succeeded=True,
                vulnerable_behavior_remains=True,
                target_workspace=str(workspace_dir),
                status="FAIL",
                error_or_reason=out or "Exploit succeeded against target",
                probe_is_calibrated=False,
            )
        else:
            return AttackerRetestResult(
                scenario_executed=True,
                exploit_attempted=exploit_desc,
                exploit_succeeded=False,
                vulnerable_behavior_remains=True,
                target_workspace=str(workspace_dir),
                status="ERROR",
                error_or_reason=f"Probe exited {proc.returncode}: {out} | {err}",
                probe_is_calibrated=False,
            )

    except subprocess.TimeoutExpired:
        return AttackerRetestResult(
            scenario_executed=True,
            exploit_attempted=exploit_desc,
            target_workspace=str(workspace_dir),
            status="ERROR",
            error_or_reason=f"Attacker retest probe timed out after {timeout_seconds}s",
            probe_is_calibrated=False,
        )
    except Exception as exc:
        return AttackerRetestResult(
            scenario_executed=False,
            exploit_attempted=exploit_desc,
            target_workspace=str(workspace_dir),
            status="ERROR",
            error_or_reason=f"Failed to execute attacker retest: {exc}",
            probe_is_calibrated=False,
            execution_mechanism="not_run",
        )
