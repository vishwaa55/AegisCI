import json
import logging
import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, List, Optional

import requests

from backend.security.parser import parse_semgrep_json
from backend.utils.scrubber import scrub_secrets

logger = logging.getLogger("aegis.security_scanner")

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_SEMGREP_RULES = os.path.join(ROOT_DIR, "experiments", "semgrep", "phase4_rules.yaml")


class SecurityScanError(Exception):
    def __init__(self, code: str, message: str):
        self.code = code
        self.message = scrub_secrets(message)
        super().__init__(self.message)


def resolve_branch_commit_sha(repo: str, branch: str, token: Optional[str] = None) -> str:
    """Resolve the head commit SHA for `repo@branch` via GitHub API, falling back to 'head'."""
    if "/" not in repo:
        return "head"
    owner, repo_name = repo.split("/", 1)
    effective_token = token if token is not None else os.getenv("GITHUB_TOKEN")
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "AegisCI-Runner",
    }
    if effective_token and effective_token.strip():
        headers["Authorization"] = f"Bearer {effective_token.strip()}"
    try:
        res = requests.get(
            f"https://api.github.com/repos/{owner}/{repo_name}/branches/{branch}",
            headers=headers,
            timeout=8,
        )
        if res.status_code == 200:
            sha = res.json().get("commit", {}).get("sha")
            if sha:
                return sha
    except Exception as exc:
        logger.warning(f"[{repo}@{branch}] Could not resolve branch HEAD commit via API: {exc}")
    return "head"


def checkout_repository_snapshot(
    repo: str,
    branch: str,
    commit_sha: Optional[str] = None,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Clones `repo` at `branch` into an isolated temporary directory outside AegisCI.
    Returns {"workspace_dir": str, "commit_sha": str}.
    Raises SecurityScanError on clone/checkout failure.
    """
    if "/" not in repo:
        raise SecurityScanError("INVALID_REPOSITORY", "Repository must be in 'owner/repo' format.")

    owner, repo_name = repo.split("/", 1)
    effective_token = token if token is not None else os.getenv("GITHUB_TOKEN")
    has_token = bool(effective_token and effective_token.strip())

    if has_token:
        clone_url = f"https://x-access-token:{effective_token.strip()}@github.com/{owner}/{repo_name}.git"
    else:
        clone_url = f"https://github.com/{owner}/{repo_name}.git"

    workspace_dir = tempfile.mkdtemp(prefix="aegis_sec_repo_")
    try:
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"

        clone_cmd = [
            "git",
            "clone",
            "--depth",
            "1",
            "--branch",
            branch,
            clone_url,
            workspace_dir,
        ]
        res = subprocess.run(
            clone_cmd,
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        if res.returncode != 0:
            err_msg = scrub_secrets((res.stderr or res.stdout or "git clone failed").strip())
            raise SecurityScanError("REPO_CHECKOUT_FAILED", f"Failed to clone {repo}@{branch}: {err_msg[:300]}")

        resolved_sha = commit_sha or "head"
        rev_res = subprocess.run(
            ["git", "rev-parse", "HEAD"],
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            timeout=10,
            env=env,
        )
        if rev_res.returncode == 0 and rev_res.stdout.strip():
            resolved_sha = rev_res.stdout.strip()

        # Remove .git so credentials/remotes cannot leak into sandboxes
        git_dir = os.path.join(workspace_dir, ".git")
        if os.path.isdir(git_dir):
            shutil.rmtree(git_dir, ignore_errors=True)

        return {
            "workspace_dir": workspace_dir,
            "commit_sha": resolved_sha,
        }
    except SecurityScanError:
        shutil.rmtree(workspace_dir, ignore_errors=True)
        raise
    except subprocess.TimeoutExpired:
        shutil.rmtree(workspace_dir, ignore_errors=True)
        raise SecurityScanError("REPO_CHECKOUT_TIMEOUT", f"Timed out cloning {repo}@{branch}.")
    except Exception as exc:
        shutil.rmtree(workspace_dir, ignore_errors=True)
        raise SecurityScanError("REPO_CHECKOUT_FAILED", f"Failed to clone {repo}@{branch}: {scrub_secrets(str(exc))}")


def _find_semgrep_executable() -> Optional[str]:
    semgrep_exe = shutil.which("semgrep") or shutil.which("pysemgrep")
    if not semgrep_exe:
        venv_semgrep = os.path.join(ROOT_DIR, "venv", "Scripts", "semgrep.exe")
        if os.path.isfile(venv_semgrep):
            semgrep_exe = venv_semgrep
    return semgrep_exe


def run_semgrep_scan(
    workspace_dir: str,
    config_path: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes Semgrep against `workspace_dir` and parses real findings.
    Distinguishes:
      - SCANNER_NOT_AVAILABLE / SCAN_TIMEOUT / SCAN_ERROR / SCAN_INVALID_OUTPUT
      - CLEAN_SCAN (0 findings, no scanner errors)
      - FINDINGS_DETECTED (>= 1 parsed findings)
    """
    if not workspace_dir or not os.path.isdir(workspace_dir):
        return {
            "status": "SCAN_ERROR",
            "findings": [],
            "raw_results_count": 0,
            "error_message": f"Workspace directory does not exist: {workspace_dir}",
        }

    semgrep_exe = _find_semgrep_executable()
    if not semgrep_exe:
        return {
            "status": "SCANNER_NOT_AVAILABLE",
            "findings": [],
            "raw_results_count": 0,
            "error_message": "Semgrep executable not found on backend.",
        }

    cfg = config_path or os.getenv("AEGIS_SEMGREP_CONFIG") or DEFAULT_SEMGREP_RULES
    if not os.path.exists(cfg) and cfg == DEFAULT_SEMGREP_RULES:
        return {
            "status": "SCAN_ERROR",
            "findings": [],
            "raw_results_count": 0,
            "error_message": f"Semgrep rule configuration not found: {cfg}",
        }

    cmd = [semgrep_exe, f"--config={cfg}", "--json", "--no-git-ignore", "."]
    try:
        res = subprocess.run(
            cmd,
            cwd=workspace_dir,
            capture_output=True,
            text=True,
            timeout=90,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "SCAN_TIMEOUT",
            "findings": [],
            "raw_results_count": 0,
            "error_message": "Semgrep scan timed out after 90s.",
        }
    except Exception as exc:
        return {
            "status": "SCAN_ERROR",
            "findings": [],
            "raw_results_count": 0,
            "error_message": f"Failed to execute Semgrep: {scrub_secrets(str(exc))}",
        }

    if not res.stdout or not res.stdout.strip():
        err = scrub_secrets((res.stderr or f"exit code {res.returncode}").strip())
        return {
            "status": "SCAN_ERROR",
            "findings": [],
            "raw_results_count": 0,
            "error_message": f"Semgrep produced no JSON output: {err[:300]}",
        }

    try:
        data = json.loads(res.stdout)
    except Exception as exc:
        return {
            "status": "SCAN_INVALID_OUTPUT",
            "findings": [],
            "raw_results_count": 0,
            "error_message": f"Malformed Semgrep JSON output: {exc}",
        }

    if not isinstance(data, dict) or "results" not in data:
        return {
            "status": "SCAN_INVALID_OUTPUT",
            "findings": [],
            "raw_results_count": 0,
            "error_message": "'results' key missing from Semgrep JSON output.",
        }

    semgrep_errors = data.get("errors", [])
    fatal_errors = [
        e for e in semgrep_errors
        if not (isinstance(e, dict) and str(e.get("level", "")).lower() == "warn")
    ]
    if fatal_errors:
        return {
            "status": "SCAN_ERROR",
            "findings": [],
            "raw_results_count": len(data.get("results") or []),
            "error_message": f"Semgrep reported {len(fatal_errors)} error(s): {str(fatal_errors[0])[:300]}",
        }

    raw_results = data.get("results") or []
    parsed_findings = parse_semgrep_json(data, filter_test_files=True)
    findings_dicts = [f.model_dump() for f in parsed_findings]

    if not findings_dicts:
        return {
            "status": "CLEAN_SCAN",
            "findings": [],
            "raw_results_count": len(raw_results),
            "error_message": None,
        }

    return {
        "status": "FINDINGS_DETECTED",
        "findings": findings_dicts,
        "raw_results_count": len(raw_results),
        "error_message": None,
    }
