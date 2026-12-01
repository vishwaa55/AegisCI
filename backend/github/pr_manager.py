"""
GitHub Pull Request Operations and Safety Guardrails for AegisCI.

Ensures:
- Dedicated per-run remediation branches (aegisci/<run-id>-functional or aegisci/<run-id>-security)
- Isolated temporary clone of the target repository (never modifies AegisCI's own repo)
- Never pushes directly to the base branch
- Base commit divergence detection before pushing
- Human review is mandatory (opens as draft PR, never auto-merges)
- Honest permission-denied handling without fabricating PR URLs
"""

import logging
import os
import shutil
import subprocess
import tempfile
from typing import Any, Dict, Optional, Tuple

import requests

from backend.utils.scrubber import scrub_secrets

logger = logging.getLogger("aegis.github")

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def check_gh_cli_status() -> Tuple[bool, str]:
    """Check if GitHub CLI (gh) is installed and authenticated."""
    try:
        res = subprocess.run(["gh", "auth", "status"], capture_output=True, text=True, timeout=5)
        if res.returncode == 0:
            return True, "GitHub CLI authenticated."
        return False, res.stderr or res.stdout or "Not logged in."
    except Exception as e:
        return False, f"GitHub CLI unavailable: {e}"


def build_remediation_branch_name(run_id: str, pipeline: str) -> str:
    norm_pipe = "security" if (pipeline or "").lower() == "security" else "functional"
    clean_id = (run_id or "run").strip().lower()
    return f"aegisci/{clean_id}-{norm_pipe}"


def deliver_remediation_branch_and_pr(
    repo_name: str,
    run_id: str,
    pipeline: str,
    title: str,
    description: str,
    patch_diff: str,
    base_branch: str = "main",
    base_commit_sha: Optional[str] = None,
    token: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Clones `repo_name` into an isolated temporary directory, verifies `base_branch` has not
    unexpectedly diverged from `base_commit_sha`, creates `aegisci/<run-id>-<pipeline>`,
    applies & commits `patch_diff`, pushes the remediation branch, and opens a Draft PR.

    Returns dict with keys:
      status: "created" | "permission_denied" | "diverged" | "invalid" | "error"
      remediation_branch, pr_url, pr_number, pr_state, message
    """
    remediation_branch = build_remediation_branch_name(run_id, pipeline)
    if base_branch.strip() == remediation_branch:
        return {
            "status": "invalid",
            "remediation_branch": remediation_branch,
            "pr_url": None,
            "pr_number": None,
            "pr_state": None,
            "message": "Remediation branch cannot be identical to base branch.",
        }

    if not patch_diff or not patch_diff.strip():
        return {
            "status": "invalid",
            "remediation_branch": remediation_branch,
            "pr_url": None,
            "pr_number": None,
            "pr_state": None,
            "message": "No validated patch diff is available to commit.",
        }

    if not repo_name or "/" not in repo_name or repo_name.startswith("owner/"):
        return {
            "status": "invalid",
            "remediation_branch": remediation_branch,
            "pr_url": None,
            "pr_number": None,
            "pr_state": None,
            "message": f"Invalid or non-remote repository: {repo_name}",
        }

    effective_token = token if token is not None else os.getenv("GITHUB_TOKEN")
    if not effective_token or not effective_token.strip():
        return {
            "status": "permission_denied",
            "remediation_branch": remediation_branch,
            "pr_url": None,
            "pr_number": None,
            "pr_state": None,
            "message": "GITHUB_TOKEN is missing on the backend. Validated patch is preserved locally for review.",
        }

    tok = effective_token.strip()
    owner, repo_slug = repo_name.split("/", 1)
    headers = {
        "Authorization": f"Bearer {tok}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "AegisCI-Runner",
    }

    # 1. Idempotency & branch-overwrite guard on GitHub
    try:
        existing_prs = requests.get(
            f"https://api.github.com/repos/{owner}/{repo_slug}/pulls",
            headers=headers,
            params={"head": f"{owner}:{remediation_branch}", "base": base_branch, "state": "open"},
            timeout=10,
        )
        if existing_prs.status_code == 200:
            prs = existing_prs.json()
            if isinstance(prs, list) and len(prs) > 0:
                pr0 = prs[0]
                return {
                    "status": "created",
                    "remediation_branch": remediation_branch,
                    "pr_url": pr0.get("html_url"),
                    "pr_number": pr0.get("number"),
                    "pr_state": pr0.get("state", "open"),
                    "message": f"Draft PR #{pr0.get('number')} already exists on GitHub.",
                }
        existing_br = requests.get(
            f"https://api.github.com/repos/{owner}/{repo_slug}/branches/{remediation_branch}",
            headers=headers,
            timeout=10,
        )
        if existing_br.status_code == 200:
            return {
                "status": "diverged",
                "remediation_branch": remediation_branch,
                "pr_url": None,
                "pr_number": None,
                "pr_state": None,
                "message": f"Branch '{remediation_branch}' already exists on GitHub; refusing to overwrite.",
            }
    except requests.RequestException:
        pass

    # 2. Check base branch head & divergence if base_commit_sha was recorded
    if base_commit_sha and base_commit_sha != "head":
        try:
            b_resp = requests.get(
                f"https://api.github.com/repos/{owner}/{repo_slug}/branches/{base_branch}",
                headers=headers,
                timeout=10,
            )
            if b_resp.status_code == 200:
                current_head = b_resp.json().get("commit", {}).get("sha")
                if current_head and current_head != base_commit_sha:
                    return {
                        "status": "diverged",
                        "remediation_branch": remediation_branch,
                        "pr_url": None,
                        "pr_number": None,
                        "pr_state": None,
                        "message": (
                            f"Base branch '{base_branch}' moved from {base_commit_sha[:8]} "
                            f"to {current_head[:8]} since remediation started."
                        ),
                    }
        except requests.RequestException:
            pass

    # 2. Clone into isolated temporary directory, apply patch, commit, and push branch
    tmp_dir = tempfile.mkdtemp(prefix="aegis_pr_")
    try:
        clone_url = f"https://x-access-token:{tok}@github.com/{owner}/{repo_slug}.git"
        env = os.environ.copy()
        env["GIT_TERMINAL_PROMPT"] = "0"

        clone_res = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", base_branch, clone_url, tmp_dir],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        if clone_res.returncode != 0:
            err = scrub_secrets((clone_res.stderr or clone_res.stdout or "git clone failed").strip())
            return {
                "status": "error",
                "remediation_branch": remediation_branch,
                "pr_url": None,
                "pr_number": None,
                "pr_state": None,
                "message": f"Failed to clone {repo_name}@{base_branch}: {err[:250]}",
            }

        subprocess.run(["git", "config", "user.name", "AegisCI Bot"], cwd=tmp_dir, check=True, env=env)
        subprocess.run(["git", "config", "user.email", "aegisci-bot@users.noreply.github.com"], cwd=tmp_dir, check=True, env=env)
        subprocess.run(["git", "checkout", "-B", remediation_branch], cwd=tmp_dir, check=True, env=env)

        from backend.agents.reviewer import apply_patch_to_directory
        apply_ok, apply_msg = apply_patch_to_directory(tmp_dir, patch_diff)
        if not apply_ok:
            return {
                "status": "error",
                "remediation_branch": remediation_branch,
                "pr_url": None,
                "pr_number": None,
                "pr_state": None,
                "message": f"Failed to apply validated patch to {remediation_branch}: {apply_msg}",
            }

        subprocess.run(["git", "add", "-A"], cwd=tmp_dir, check=True, env=env)
        commit_type = "fix(security)" if pipeline == "security" else "fix(agent)"
        commit_msg = f"{commit_type}: validated remediation for {run_id}\n\n{title}"
        commit_res = subprocess.run(
            ["git", "commit", "-m", commit_msg],
            cwd=tmp_dir,
            capture_output=True,
            text=True,
            env=env,
        )
        if commit_res.returncode != 0:
            err = scrub_secrets((commit_res.stderr or commit_res.stdout or "git commit failed").strip())
            return {
                "status": "error",
                "remediation_branch": remediation_branch,
                "pr_url": None,
                "pr_number": None,
                "pr_state": None,
                "message": f"Failed to commit changes: {err[:250]}",
            }

        pushed_commit_sha = subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=tmp_dir, text=True, env=env
        ).strip()

        push_res = subprocess.run(
            ["git", "push", "-u", "origin", remediation_branch],
            cwd=tmp_dir,
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        if push_res.returncode != 0:
            err = scrub_secrets((push_res.stderr or push_res.stdout or "git push failed").strip())
            is_perm = any(k in err.lower() for k in ("403", "permission", "denied", "not accessible", "401"))
            return {
                "status": "permission_denied" if is_perm else "error",
                "remediation_branch": remediation_branch,
                "pr_url": None,
                "pr_number": None,
                "pr_state": None,
                "message": (
                    f"GitHub write permission denied pushing branch '{remediation_branch}' "
                    f"(requires contents:write and pull_requests:write). Validated patch is preserved."
                    if is_perm
                    else f"Failed to push branch '{remediation_branch}': {err[:250]}"
                ),
            }

        # 3b. Compare source and base branches on GitHub to confirm pushed commit
        compare_ahead_by = None
        try:
            cmp_resp = requests.get(
                f"https://api.github.com/repos/{owner}/{repo_slug}/compare/{base_branch}...{remediation_branch}",
                headers=headers,
                timeout=10,
            )
            if cmp_resp.status_code == 200:
                compare_ahead_by = cmp_resp.json().get("ahead_by")
        except requests.RequestException:
            pass

        # 4. Create Draft PR via GitHub REST API
        pr_resp = requests.post(
            f"https://api.github.com/repos/{owner}/{repo_slug}/pulls",
            headers=headers,
            json={
                "title": f"[AegisCI Draft] {title}",
                "body": description,
                "head": remediation_branch,
                "base": base_branch,
                "draft": True,
            },
            timeout=15,
        )
        if pr_resp.status_code in (200, 201):
            pr_data = pr_resp.json()
            return {
                "status": "created",
                "remediation_branch": remediation_branch,
                "pushed_commit_sha": pushed_commit_sha,
                "compare_ahead_by": compare_ahead_by,
                "pr_url": pr_data.get("html_url"),
                "pr_number": pr_data.get("number"),
                "pr_state": pr_data.get("state", "open"),
                "message": f"Draft PR #{pr_data.get('number')} created on GitHub.",
            }

        err_body = scrub_secrets(pr_resp.text[:300])
        is_perm = pr_resp.status_code in (401, 403)
        return {
            "status": "permission_denied" if is_perm else "error",
            "remediation_branch": remediation_branch,
            "pr_url": None,
            "pr_number": None,
            "pr_state": None,
            "message": (
                f"GitHub token lacks pull_requests:write permission (HTTP {pr_resp.status_code}). "
                f"Branch '{remediation_branch}' was pushed and validated patch is preserved."
                if is_perm
                else f"GitHub PR creation failed (HTTP {pr_resp.status_code}): {err_body}"
            ),
        }
    except Exception as exc:
        return {
            "status": "error",
            "remediation_branch": remediation_branch,
            "pr_url": None,
            "pr_number": None,
            "pr_state": None,
            "message": f"PR delivery error: {scrub_secrets(str(exc))[:250]}",
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def create_remediation_pull_request(
    repo_name: str,
    branch_name: str,
    title: str,
    description: str,
    patch_diff: str,
    incident_id: str,
    base_branch: str = "main",
    is_security: bool = False,
) -> Tuple[Optional[str], str]:
    """
    Backward-compatible wrapper around deliver_remediation_branch_and_pr.
    Never returns a fabricated GitHub PR URL when remote creation fails.
    """
    pipeline = "security" if is_security else "functional"
    res = deliver_remediation_branch_and_pr(
        repo_name=repo_name,
        run_id=incident_id,
        pipeline=pipeline,
        title=title,
        description=description,
        patch_diff=patch_diff,
        base_branch=base_branch,
    )
    return res.get("pr_url"), res.get("message", "")
