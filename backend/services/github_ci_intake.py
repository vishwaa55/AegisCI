import io
import logging
import os
import zipfile
from typing import Any, Dict, List, Optional

import requests

from backend.utils.scrubber import scrub_secrets

logger = logging.getLogger("aegis.ci_intake")

FAILING_CONCLUSIONS = {"failure", "timed_out", "startup_failure", "action_required"}
IN_PROGRESS_STATUSES = {"in_progress", "queued", "requested", "waiting", "pending"}


class CIIntakeError(Exception):
    def __init__(self, status_code: int, code: str, message: str):
        self.status_code = status_code
        self.code = code
        self.message = message
        super().__init__(message)


def _github_headers(token: Optional[str]) -> Dict[str, str]:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "AegisCI-Runner",
    }
    if token and token.strip():
        headers["Authorization"] = f"Bearer {token.strip()}"
    return headers


def _extract_logs_from_zip(zip_bytes: bytes, preferred_job_names: List[str], max_chars: int = 24000) -> str:
    """Extract and sanitize relevant log text from a GitHub Actions logs ZIP archive."""
    chunks: List[str] = []
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            names = [n for n in zf.namelist() if not n.endswith("/")]
            # Prioritize logs belonging to failed jobs
            preferred = [
                n for n in names
                if any(j.lower() in n.lower() for j in preferred_job_names)
            ]
            ordered = preferred if preferred else names
            for fname in ordered[:8]:
                try:
                    raw = zf.read(fname).decode("utf-8", errors="replace")
                    tail = raw[-8000:] if len(raw) > 8000 else raw
                    chunks.append(f"=== {fname} ===\n{tail}")
                except Exception:
                    continue
    except zipfile.BadZipFile:
        return ""

    combined = "\n\n".join(chunks)
    if len(combined) > max_chars:
        combined = combined[-max_chars:]
    return scrub_secrets(combined)


def fetch_github_actions_failure(repo: str, branch: str, token: Optional[str] = None) -> Dict[str, Any]:
    """
    Queries GitHub Actions for the latest genuine failing workflow run on `repo` & `branch`,
    retrieves its failed job/step metadata and ZIP logs, and returns sanitized failure evidence.
    Raises CIIntakeError with specific, actionable user-facing codes on any failure.
    """
    if "/" not in repo:
        raise CIIntakeError(422, "INVALID_REPOSITORY", "Repository must be in 'owner/repo' format.")

    owner, repo_name = repo.split("/", 1)
    effective_token = token if token is not None else os.getenv("GITHUB_TOKEN")
    has_token = bool(effective_token and effective_token.strip())
    headers = _github_headers(effective_token)

    runs_url = f"https://api.github.com/repos/{owner}/{repo_name}/actions/runs"
    try:
        runs_resp = requests.get(
            runs_url,
            params={"branch": branch, "per_page": 10},
            headers=headers,
            timeout=10,
        )
    except requests.RequestException as exc:
        logger.warning(f"[{repo}@{branch}] GitHub Actions runs request failed: {exc}")
        raise CIIntakeError(
            422,
            "GITHUB_API_UNAVAILABLE",
            "Could not reach GitHub Actions API to inspect workflow runs. Please retry shortly.",
        )

    if runs_resp.status_code == 401:
        raise CIIntakeError(
            422,
            "GITHUB_AUTH_INVALID",
            "GitHub authentication token is invalid or expired. Update GITHUB_TOKEN on the backend.",
        )
    if runs_resp.status_code == 403:
        if runs_resp.headers.get("X-RateLimit-Remaining") == "0":
            raise CIIntakeError(
                422,
                "GITHUB_RATE_LIMITED",
                "GitHub API rate limit exceeded. Configure GITHUB_TOKEN on the backend or wait and retry.",
            )
        if not has_token:
            raise CIIntakeError(
                422,
                "GITHUB_AUTH_MISSING",
                "GitHub authentication (GITHUB_TOKEN) is missing on the backend to inspect Actions runs.",
            )
        raise CIIntakeError(
            422,
            "GITHUB_ACCESS_INSUFFICIENT",
            "GitHub token lacks sufficient permissions (requires actions:read / repo) to inspect workflow runs.",
        )
    if runs_resp.status_code == 404:
        raise CIIntakeError(
            422,
            "MISSING_CI_FAILURE",
            f"Could not retrieve GitHub Actions runs for {repo} on branch {branch} (repository, branch, or Actions unavailable).",
        )
    if runs_resp.status_code >= 500 or runs_resp.status_code != 200:
        raise CIIntakeError(
            422,
            "GITHUB_API_UNAVAILABLE",
            f"GitHub Actions API returned unexpected status {runs_resp.status_code}.",
        )

    all_runs = runs_resp.json().get("workflow_runs") or []
    # Strictly filter to requested repository & branch
    branch_runs = [
        r for r in all_runs
        if r.get("head_branch") == branch
        and (
            not r.get("repository", {}).get("full_name")
            or r["repository"]["full_name"].lower() == repo.lower()
        )
    ]

    if not branch_runs:
        raise CIIntakeError(
            422,
            "MISSING_CI_FAILURE",
            f"No GitHub Actions workflow runs were found on branch {branch}.",
        )

    failing_run = next(
        (
            r for r in branch_runs
            if r.get("status") == "completed" and (r.get("conclusion") or "").lower() in FAILING_CONCLUSIONS
        ),
        None,
    )

    if not failing_run:
        latest = branch_runs[0]
        latest_status = (latest.get("status") or "").lower()
        latest_conc = (latest.get("conclusion") or "").lower()
        if latest_status in IN_PROGRESS_STATUSES:
            raise CIIntakeError(
                422,
                "CI_WORKFLOW_IN_PROGRESS",
                f"GitHub Actions workflow #{latest.get('id')} on branch {branch} is still {latest_status}. Wait for completion before starting remediation.",
            )
        if latest_status == "completed" and latest_conc == "success":
            raise CIIntakeError(
                422,
                "NO_FAILING_CI_RUN",
                f"Latest GitHub Actions workflow #{latest.get('id')} on branch {branch} completed successfully. No failing CI run was detected.",
            )
        raise CIIntakeError(
            422,
            "MISSING_CI_FAILURE",
            f"No failing GitHub Actions workflow run was detected on branch {branch} (latest conclusion: {latest_conc or latest_status}).",
        )

    gh_run_id = failing_run["id"]
    head_sha = failing_run.get("head_sha") or "head"
    workflow_name = failing_run.get("name") or "CI"

    # Fetch jobs to identify failed job/step names
    failed_job_names: List[str] = []
    failed_step_desc: List[str] = []
    jobs_url = f"https://api.github.com/repos/{owner}/{repo_name}/actions/runs/{gh_run_id}/jobs"
    try:
        jobs_resp = requests.get(jobs_url, headers=headers, timeout=10)
        if jobs_resp.status_code == 200:
            for job in jobs_resp.json().get("jobs") or []:
                if (job.get("conclusion") or "").lower() in FAILING_CONCLUSIONS:
                    jname = job.get("name") or "job"
                    failed_job_names.append(jname)
                    failed_steps = [
                        s.get("name") for s in (job.get("steps") or [])
                        if (s.get("conclusion") or "").lower() in FAILING_CONCLUSIONS
                    ]
                    if failed_steps:
                        failed_step_desc.append(f"job '{jname}' (failed step: {', '.join(failed_steps)})")
                    else:
                        failed_step_desc.append(f"job '{jname}'")
    except requests.RequestException:
        pass

    failure_summary = "; ".join(failed_step_desc) if failed_step_desc else f"workflow '{workflow_name}'"

    # Retrieve actual workflow run logs
    logs_url = f"https://api.github.com/repos/{owner}/{repo_name}/actions/runs/{gh_run_id}/logs"
    try:
        logs_resp = requests.get(logs_url, headers=headers, timeout=15, allow_redirects=True)
    except requests.RequestException as exc:
        logger.warning(f"[{repo}@{branch}] Failed downloading logs for run {gh_run_id}: {exc}")
        raise CIIntakeError(
            422,
            "CI_LOGS_UNAVAILABLE",
            f"Found failing GitHub Actions run #{gh_run_id} ({failure_summary}), but failed to download its CI logs.",
        )

    if logs_resp.status_code == 401:
        raise CIIntakeError(
            422,
            "GITHUB_AUTH_INVALID",
            f"Found failing GitHub Actions run #{gh_run_id} ({failure_summary}), but GITHUB_TOKEN is invalid or expired to download CI logs.",
        )
    if logs_resp.status_code == 403:
        if logs_resp.headers.get("X-RateLimit-Remaining") == "0":
            raise CIIntakeError(
                422,
                "GITHUB_RATE_LIMITED",
                f"Found failing GitHub Actions run #{gh_run_id}, but GitHub API rate limit was exceeded while downloading CI logs.",
            )
        if not has_token:
            raise CIIntakeError(
                422,
                "GITHUB_AUTH_MISSING",
                f"Found failing GitHub Actions run #{gh_run_id} ({failure_summary}), but GITHUB_TOKEN is missing on the backend to download CI logs. Configure GITHUB_TOKEN with actions:read access.",
            )
        raise CIIntakeError(
            422,
            "GITHUB_ACCESS_INSUFFICIENT",
            f"Found failing GitHub Actions run #{gh_run_id} ({failure_summary}), but GITHUB_TOKEN lacks permission (requires actions:read) to download CI logs.",
        )
    if logs_resp.status_code in (404, 410):
        raise CIIntakeError(
            422,
            "CI_LOGS_UNAVAILABLE",
            f"Found failing GitHub Actions run #{gh_run_id} ({failure_summary}), but its CI logs have expired or are unavailable.",
        )
    if logs_resp.status_code != 200:
        raise CIIntakeError(
            422,
            "CI_LOGS_UNAVAILABLE",
            f"Found failing GitHub Actions run #{gh_run_id} ({failure_summary}), but log retrieval returned HTTP {logs_resp.status_code}.",
        )

    extracted_logs = _extract_logs_from_zip(logs_resp.content, failed_job_names)
    if not extracted_logs.strip():
        raise CIIntakeError(
            422,
            "CI_LOGS_UNAVAILABLE",
            f"Found failing GitHub Actions run #{gh_run_id} ({failure_summary}), but the downloaded log archive contained no readable failure logs.",
        )

    return {
        "gh_run_id": gh_run_id,
        "commit_sha": head_sha,
        "workflow_name": workflow_name,
        "failed_jobs": failed_job_names,
        "logs": extracted_logs,
    }

