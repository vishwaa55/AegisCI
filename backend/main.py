import asyncio
import hashlib
import hmac
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import requests
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from backend.database import Base, engine, get_db, SessionLocal
from backend.models import Incident, KnownFailure, RepoMonitor, ExecutionEvent
from backend.agents.graph import aegis_graph
from backend.agents.state import AegisAgentState
from backend.security.parser import parse_semgrep_json
from backend.utils.scrubber import scrub_secrets, scrub_data
from backend.utils.time_utils import to_utc_iso

OPERATIONAL_ORIGINS = ("dashboard_run", "webhook", "external_integration")

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("aegis.main")

# Create database tables and ensure migrations
from backend.database import init_db
init_db()

app = FastAPI(
    title="AegisCI — Multi-Agent Automated CI/CD Repair Pipeline",
    description="Backend engine driving autonomous failure diagnosis, patch generation, and review.",
    version="0.1.0",
)

# CORS middleware - allow only origins listed in CORS_ORIGINS (or localhost dev defaults)
cors_origins_env = os.getenv("CORS_ORIGINS", "")
if cors_origins_env.strip():
    allowed_origins = [o.strip() for o in cors_origins_env.split(",") if o.strip()]
else:
    allowed_origins = ["http://localhost:3000", "http://127.0.0.1:3000"]

app.add_middleware(
    CORSMiddleware,
    allow_origins=allowed_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)



# Pydantic Schemas
class IncidentCreate(BaseModel):
    repo: str = Field(default="local/AegisCI", description="Repository name e.g. owner/repo")
    commit_sha: str = Field(default="head", description="Commit SHA that failed CI")
    branch: str = Field(default="main", description="Branch name")
    run_id: Optional[str] = Field(default=None, description="CI workflow run ID")
    logs: str = Field(..., description="Raw CI test/build failure logs")


class IncidentResponse(BaseModel):
    incident_id: str
    status: str
    message: str
    repo: str
    commit_sha: str
    branch: str


class KnownFailureCreate(BaseModel):
    signature: str = Field(..., description="Signature text or substring in logs")
    category: str = Field(default="flaky_test")
    reason: str = Field(..., description="Explanation of why this is ignored")


def run_agent_workflow_background(initial_state: AegisAgentState):
    """
    Background worker that runs the LangGraph multi-agent repair chain.
    """
    incident_id = initial_state["incident_id"]
    logger.info(f"[{incident_id}] Starting LangGraph multi-agent repair pipeline...")
    try:
        final_state = aegis_graph.invoke(initial_state)
        outcome = final_state.get("final_outcome", "unknown")
        logger.info(f"[{incident_id}] Agent pipeline finished with outcome: {outcome}")
    except Exception as e:
        logger.error(f"[{incident_id}] Agent pipeline execution failed: {e}", exc_info=True)
        # Update DB on unhandled crash
        db = SessionLocal()
        try:
            inc = db.query(Incident).filter(Incident.id == incident_id).first()
            if inc:
                inc.final_outcome = "error"
                inc.notes = f"Pipeline execution error: {str(e)}"
                db.commit()
        finally:
            db.close()
        try:
            from backend.services.event_recorder import record_execution_event
            record_execution_event(
                run_id=incident_id,
                event_type="run_failed",
                stage="pipeline",
                agent="system",
                status="failed",
                title="Pipeline execution failed",
                summary=f"Pipeline execution error: {str(e)}",
                error=str(e),
            )
        except Exception:
            logger.exception(f"[{incident_id}] Failed to record run_failed execution event")


@app.get("/health")
def health_check():
    """Health check endpoint for AegisCI backend."""
    return {
        "status": "healthy",
        "service": "AegisCI Backend",
        "version": "0.1.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/incident", response_model=IncidentResponse)
def report_incident(
    payload: IncidentCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """
    Receives failure event from CI pipeline hook, records incident in SQLite,
    and kicks off the LangGraph agent chain asynchronously.
    """
    incident_id = f"inc-{uuid.uuid4().hex[:8]}"
    run_id = payload.run_id or f"run-{uuid.uuid4().hex[:6]}"

    # Check for duplicate incident to avoid redundant processing
    existing = db.query(Incident).filter(
        Incident.run_id == run_id,
        Incident.commit_sha == payload.commit_sha,
        Incident.final_outcome != "error",
    ).first()
    if existing:
        logger.info(f"Duplicate incident intake detected for run {run_id}@{payload.commit_sha}. Returning existing record.")
        return IncidentResponse(
            incident_id=existing.id,
            status=existing.final_outcome or "processing",
            message=f"Incident for run {run_id} already registered.",
            repo=existing.repo,
            commit_sha=existing.commit_sha,
            branch=existing.branch,
        )

    # Sanitize logs of secrets before storage
    clean_logs = scrub_secrets(payload.logs)

    # Record initial incident state in DB
    incident_record = Incident(
        id=incident_id,
        repo=payload.repo,
        commit_sha=payload.commit_sha,
        branch=payload.branch,
        run_id=run_id,
        raw_logs=clean_logs,
        final_outcome="processing",
    )
    db.add(incident_record)
    db.commit()

    initial_state: AegisAgentState = {
        "incident_id": incident_id,
        "repo": payload.repo,
        "commit_sha": payload.commit_sha,
        "branch": payload.branch,
        "run_id": run_id,
        "raw_logs": clean_logs,
        "cleaned_logs": "",
        "is_flaky_ignored": False,
        "flaky_reason": None,
        "diagnosis_category": None,
        "diagnosis_confidence": 0.0,
        "affected_files": [],
        "evidence": "",
        "current_patch": None,
        "guardrail_passed": True,
        "guardrail_error": None,
        "rejection_memory_context": "",
        "current_attempt": 0,
        "max_attempts": 3,
        "patch_history": [],
        "test_passed": False,
        "test_output": "",
        # Security workflow fields (unused for CI-failure pipeline)
        "security_findings": [],
        "active_finding_id": None,
        "attacker_assessment": None,
        "defender_a_proposal": None,
        "defender_b_proposal": None,
        "debate_history": [],
        "judge_decision": None,
        "security_remediation_round": 0,
        "max_security_rounds": 3,
        "final_outcome": "processing",
        "pr_link": None,
        "pr_branch": None,
        "summary_notes": "",
        "agent_execution_log": [],
    }

    # Launch LangGraph agent workflow asynchronously
    background_tasks.add_task(run_agent_workflow_background, initial_state)

    logger.info(f"[{incident_id}] Incident registered for repo {payload.repo}@{payload.commit_sha}")

    return IncidentResponse(
        incident_id=incident_id,
        status="processing",
        message="AegisCI multi-agent repair chain triggered asynchronously.",
        repo=payload.repo,
        commit_sha=payload.commit_sha,
        branch=payload.branch,
    )


@app.get("/incidents")
def list_incidents(db: Session = Depends(get_db)):
    """Retrieve list of all logged incidents."""
    incidents = db.query(Incident).order_by(Incident.timestamp.desc()).limit(50).all()
    return [
        {
            "id": inc.id,
            "repo": inc.repo,
            "commit_sha": inc.commit_sha,
            "branch": inc.branch,
            "run_id": inc.run_id,
            "timestamp": inc.timestamp.isoformat() if inc.timestamp else None,
            "diagnosis_category": inc.diagnosis_category,
            "diagnosis_confidence": inc.diagnosis_confidence,
            "affected_files": inc.affected_files,
            "attempts_made": inc.attempts_made,
            "final_outcome": inc.final_outcome,
            "pr_link": inc.pr_link,
            "pr_branch": inc.pr_branch,
            "notes": inc.notes,
        }
        for inc in incidents
    ]


@app.get("/incidents/{incident_id}")
def get_incident(incident_id: str, db: Session = Depends(get_db)):
    """Retrieve full details of a specific incident including patch diff."""
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incident not found")
    return {
        "id": inc.id,
        "repo": inc.repo,
        "commit_sha": inc.commit_sha,
        "branch": inc.branch,
        "run_id": inc.run_id,
        "timestamp": inc.timestamp.isoformat() if inc.timestamp else None,
        "diagnosis_category": inc.diagnosis_category,
        "diagnosis_confidence": inc.diagnosis_confidence,
        "affected_files": inc.affected_files,
        "evidence": inc.evidence,
        "attempts_made": inc.attempts_made,
        "final_outcome": inc.final_outcome,
        "pr_link": inc.pr_link,
        "pr_branch": inc.pr_branch,
        "patch_diff": inc.patch_diff,
        "notes": inc.notes,
    }


# ---------------------------------------------------------------------------
# Dashboard Start Screen Specification Endpoints
# ---------------------------------------------------------------------------

class SpecificationAPIException(Exception):
    def __init__(self, status_code: int, code: str, message: str):
        self.status_code = status_code
        self.code = code
        self.message = message


@app.exception_handler(SpecificationAPIException)
def spec_api_exception_handler(request: Request, exc: SpecificationAPIException):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}}
    )


def parse_and_normalize_repository(repo_input: str) -> Tuple[str, Optional[str]]:
    """
    Validates and normalizes repository input according to strict rules.
    Accepts:
      - 'owner/repo'
      - 'https://github.com/owner/repo' (with optional trailing slash or .git suffix)
      - 'https://github.com/owner/repo/tree/{branch}' (extracts branch)
    Rejects other hosts, query strings, extra path segments, and whitespace.
    Owner: 1 to 39 letters, digits or hyphens. Cannot start or end with a hyphen.
    Repo: 1 to 100 letters, digits, dots, underscores or hyphens. Not '.' or '..'.
    Normalizes to owner/repo, preserving case.
    """
    if not repo_input or not isinstance(repo_input, str):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_REPOSITORY",
            message="Repository identifier cannot be empty."
        )

    if re.search(r"\s", repo_input):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_REPOSITORY",
            message="Repository identifier must not contain whitespace."
        )

    s = repo_input.strip()

    if "?" in s or "#" in s:
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_REPOSITORY",
            message="Repository URL must not contain query strings or fragments."
        )

    branch_from_url: Optional[str] = None

    if s.startswith("http://") or s.startswith("https://"):
        tree_match = re.match(r"^https?://github\.com/([^/]+)/([^/]+)/tree/(.+?)/?$", s)
        if tree_match:
            owner, repo_name, branch_from_url = tree_match.groups()
        else:
            url_match = re.match(r"^https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$", s)
            if not url_match:
                raise SpecificationAPIException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    code="INVALID_REPOSITORY",
                    message="Invalid repository URL. Only GitHub URLs ('https://github.com/owner/repo') are supported."
                )
            owner, repo_name = url_match.groups()
    else:
        parts = s.split("/")
        if len(parts) != 2:
            raise SpecificationAPIException(
                status_code=status.HTTP_400_BAD_REQUEST,
                code="INVALID_REPOSITORY",
                message="Expected repository in 'owner/repo' format."
            )
        owner, repo_name = parts
        if repo_name.endswith(".git"):
            repo_name = repo_name[:-4]

    if not re.match(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$", owner):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_REPOSITORY",
            message=f"Invalid owner '{owner}'. Must be 1-39 alphanumeric chars or hyphens, not starting or ending with hyphen."
        )

    if repo_name in (".", "..") or not re.match(r"^[a-zA-Z0-9_.-]{1,100}$", repo_name):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_REPOSITORY",
            message=f"Invalid repository name '{repo_name}'. Must be 1-100 characters and not '.' or '..'."
        )

    return f"{owner}/{repo_name}", branch_from_url


def validate_branch_name(branch: str):
    """
    1 to 255 characters. No spaces. No '..'. None of ~ ^ : ? * [ or backslash.
    Must not start with '-' or '/', or end with '/' or '.lock'.
    """
    if not branch or not isinstance(branch, str):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_BRANCH",
            message="Branch name cannot be empty."
        )

    if len(branch) > 255:
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_BRANCH",
            message="Branch name must not exceed 255 characters."
        )

    if re.search(r"\s", branch):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_BRANCH",
            message="Branch name must not contain spaces."
        )

    if ".." in branch:
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_BRANCH",
            message="Branch name must not contain '..'."
        )

    forbidden_chars = r"[~^:?*\[\\]"
    if re.search(forbidden_chars, branch):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_BRANCH",
            message="Branch name contains invalid git ref characters (~ ^ : ? * [ \\)."
        )

    if branch.startswith("-") or branch.startswith("/"):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_BRANCH",
            message="Branch name must not start with '-' or '/'."
        )

    if branch.endswith("/") or branch.endswith(".lock"):
        raise SpecificationAPIException(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="INVALID_BRANCH",
            message="Branch name must not end with '/' or '.lock'."
        )



def verify_github_webhook_signature(payload_bytes: bytes, signature_header: Optional[str]) -> bool:
    """
    Verifies GitHub X-Hub-Signature-256 header with HMAC-SHA256 and constant-time comparison.
    A failed signature returns False.
    """
    secret = os.getenv("GITHUB_WEBHOOK_SECRET") or os.getenv("AEGIS_WEBHOOK_SECRET")
    if not secret:
        return True
    if not signature_header or not signature_header.startswith("sha256="):
        return False
    signature = signature_header[7:]
    expected = hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature)


# ---------------------------------------------------------------------------
# 1. Health Endpoint: GET /api/health
# ---------------------------------------------------------------------------

@app.get("/api/health")
def get_api_health(db: Session = Depends(get_db)):
    """
    Returns database connectivity status and whether GitHub authentication is configured.
    Never returns token values or secrets.
    """
    db_status = "ok"
    try:
        db.execute(text("SELECT 1"))
    except Exception as e:
        logger.error(f"Health check database query error: {e}")
        db_status = "error"

    gh_auth = "configured" if bool(os.getenv("GITHUB_TOKEN")) else "missing"

    return {
        "database": db_status,
        "github_auth": gh_auth,
    }


# ---------------------------------------------------------------------------
# 2. Repository Validation: POST /api/repositories/validate
# ---------------------------------------------------------------------------

class RepositoryValidateRequest(BaseModel):
    repository: str
    branch: Optional[str] = "main"


@app.post("/api/repositories/validate")
def validate_repository(payload: RepositoryValidateRequest):
    """
    Validates repository and branch accessibility against GitHub API.
    Public repositories are checked without a token; returns GITHUB_AUTH_MISSING
    only when access requires one.
    """
    normalized_repo, branch_from_url = parse_and_normalize_repository(payload.repository)
    branch = branch_from_url or payload.branch or "main"
    branch = branch.strip()
    validate_branch_name(branch)

    owner, repo_name = normalized_repo.split("/")
    token = os.getenv("GITHUB_TOKEN")
    headers = {
        "Accept": "application/vnd.github.v3+json",
        "User-Agent": "AegisCI-Validator",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    # Request 1: GET /repos/{owner}/{repo}
    repo_url = f"https://api.github.com/repos/{owner}/{repo_name}"
    try:
        res = requests.get(repo_url, headers=headers, timeout=8)
    except Exception as e:
        logger.error(f"GitHub API connection error for {normalized_repo}: {e}")
        return JSONResponse(
            status_code=503,
            content={"error": {"code": "GITHUB_UNAVAILABLE", "message": "GitHub API is currently unreachable."}}
        )

    if res.status_code == 404:
        # If token is missing, check whether user may be trying to access a private repository
        if not token:
            # Check if token is explicitly required
            return JSONResponse(
                status_code=404,
                content={"error": {"code": "NOT_FOUND", "message": f"Repository '{normalized_repo}' was not found. If this repository is private, configure GITHUB_TOKEN on the server."}}
            )
        return JSONResponse(
            status_code=404,
            content={"error": {"code": "NOT_FOUND", "message": f"Repository '{normalized_repo}' was not found."}}
        )

    if res.status_code == 401:
        if not token:
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "GITHUB_AUTH_MISSING", "message": "Access to this repository requires GitHub authentication. GITHUB_TOKEN is not configured."}}
            )
        return JSONResponse(
            status_code=403,
            content={"error": {"code": "ACCESS_DENIED", "message": "Access denied to repository with configured credentials."}}
        )

    if res.status_code == 403:
        if "rate limit" in res.text.lower():
            return JSONResponse(
                status_code=503,
                content={"error": {"code": "GITHUB_UNAVAILABLE", "message": "GitHub API rate limit exceeded."}}
            )
        if not token:
            return JSONResponse(
                status_code=401,
                content={"error": {"code": "GITHUB_AUTH_MISSING", "message": "Access to this repository requires GitHub authentication."}}
            )
        return JSONResponse(
            status_code=403,
            content={"error": {"code": "ACCESS_DENIED", "message": "Access denied to repository with configured credentials."}}
        )

    if res.status_code >= 500:
        return JSONResponse(
            status_code=503,
            content={"error": {"code": "GITHUB_UNAVAILABLE", "message": f"GitHub returned server error {res.status_code}."}}
        )

    if res.status_code != 200:
        return JSONResponse(
            status_code=res.status_code,
            content={"error": {"code": "GITHUB_UNAVAILABLE", "message": f"GitHub API check failed with status {res.status_code}."}}
        )

    repo_data = res.json()
    visibility = "private" if repo_data.get("private") else "public"
    accessible = True

    # Request 2: GET /repos/{owner}/{repo}/branches/{branch}
    branch_url = f"https://api.github.com/repos/{owner}/{repo_name}/branches/{branch}"
    try:
        b_res = requests.get(branch_url, headers=headers, timeout=8)
    except Exception as e:
        logger.error(f"GitHub API branch check error for {normalized_repo}@{branch}: {e}")
        return JSONResponse(
            status_code=503,
            content={"error": {"code": "GITHUB_UNAVAILABLE", "message": "GitHub API connection failed while verifying branch."}}
        )

    if b_res.status_code == 404:
        return JSONResponse(
            status_code=404,
            content={"error": {"code": "BRANCH_NOT_FOUND", "message": f"Branch '{branch}' was not found in repository '{normalized_repo}'."}}
        )

    if b_res.status_code != 200:
        return JSONResponse(
            status_code=b_res.status_code,
            content={"error": {"code": "GITHUB_UNAVAILABLE", "message": f"Branch verification returned status {b_res.status_code}."}}
        )

    return {
        "repository": normalized_repo,
        "branch": branch,
        "visibility": visibility,
        "accessible": accessible,
        "branch_exists": True,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


# ---------------------------------------------------------------------------
# 3. Runs Intake & Listing: POST /api/runs & GET /api/runs
# ---------------------------------------------------------------------------

class RunCreateRequest(BaseModel):
    repository: str
    branch: Optional[str] = "main"
    pipeline: Optional[str] = "functional"
    logs: Optional[str] = None


@app.post("/api/runs", status_code=status.HTTP_202_ACCEPTED)
def start_remediation_run(
    payload: RunCreateRequest,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key"),
):
    """
    Submits a remediation run. Persists run row before dispatching.
    Returns 202 on success, 409 for active duplicate, 422 when required CI evidence is missing.
    """
    normalized_repo, branch_from_url = parse_and_normalize_repository(payload.repository)
    branch = branch_from_url or payload.branch or "main"
    branch = branch.strip()
    validate_branch_name(branch)

    pipeline = (payload.pipeline or "functional").strip().lower()
    if pipeline not in ("functional", "security"):
        pipeline = "functional"

    # Idempotency / Duplicate check: return 409 for active duplicate
    active = db.query(Incident).filter(
        Incident.repo == normalized_repo,
        Incident.branch == branch,
        Incident.final_outcome.in_(["pending", "processing", "analyzing", "patching"])
    ).order_by(Incident.timestamp.desc()).first()

    if active:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "error": {
                    "code": "CONFLICT",
                    "message": f"An active run ({active.id}) already exists for {normalized_repo}@{branch}."
                }
            }
        )

    # CI Failure Evidence verification (functional runs require failing CI evidence;
    # security runs perform a real Semgrep scan on the repository commit)
    clean_logs = scrub_secrets(payload.logs or "")
    commit_sha = "head"
    if pipeline == "security":
        if not clean_logs:
            clean_logs = f"Security Semgrep scan initiated for {normalized_repo}@{branch}"
        from backend.services.security_scanner import resolve_branch_commit_sha
        commit_sha = resolve_branch_commit_sha(normalized_repo, branch)
    elif not clean_logs:
        # Check if an existing failure record exists in DB for this repo and branch
        recent_fail = db.query(Incident).filter(
            Incident.repo == normalized_repo,
            Incident.branch == branch,
            Incident.raw_logs.isnot(None),
            Incident.raw_logs != ""
        ).order_by(Incident.timestamp.desc()).first()

        if recent_fail and recent_fail.raw_logs:
            clean_logs = recent_fail.raw_logs
            if recent_fail.commit_sha and recent_fail.commit_sha != "head":
                commit_sha = recent_fail.commit_sha
        elif os.getenv("AEGIS_REQUIRE_CI_EVIDENCE", "true").lower() == "true":
            # Query genuine GitHub Actions workflow runs and failure logs
            from backend.services.github_ci_intake import CIIntakeError, fetch_github_actions_failure
            try:
                ci_info = fetch_github_actions_failure(normalized_repo, branch)
                clean_logs = ci_info["logs"]
                if ci_info.get("commit_sha"):
                    commit_sha = ci_info["commit_sha"]
            except CIIntakeError as exc:
                return JSONResponse(
                    status_code=exc.status_code,
                    content={
                        "error": {
                            "code": exc.code,
                            "message": exc.message,
                        }
                    },
                )
        else:
            clean_logs = f"Manual remediation run initiated for {normalized_repo}@{branch}"

    # Get branch head commit SHA if available and not already resolved from CI run
    token = os.getenv("GITHUB_TOKEN")
    if commit_sha == "head" and token and "/" in normalized_repo:
        try:
            owner, repo_name = normalized_repo.split("/")
            gh_res = requests.get(
                f"https://api.github.com/repos/{owner}/{repo_name}/branches/{branch}",
                headers={"Authorization": f"Bearer {token}", "User-Agent": "AegisCI-Runner"},
                timeout=5
            )
            if gh_res.status_code == 200:
                commit_sha = gh_res.json().get("commit", {}).get("sha", "head")
        except Exception:
            pass

    # Persist the run row BEFORE dispatching
    prefix = "sec" if pipeline == "security" else "inc"
    run_id = f"{prefix}-{uuid.uuid4().hex[:8]}"
    incident_record = Incident(
        id=run_id,
        repo=normalized_repo,
        commit_sha=commit_sha,
        branch=branch,
        run_id=run_id,
        raw_logs=clean_logs,
        final_outcome="pending",
        pipeline=pipeline,
        origin="dashboard_run",
    )
    db.add(incident_record)
    db.commit()
    db.refresh(incident_record)

    # Dispatch to appropriate LangGraph pipeline
    if pipeline == "security":
        initial_sec_state: AegisAgentState = {
            "incident_id": run_id,
            "repo": normalized_repo,
            "commit_sha": commit_sha,
            "branch": branch,
            "run_id": run_id,
            "raw_logs": clean_logs,
            "cleaned_logs": "",
            "is_flaky_ignored": False,
            "flaky_reason": None,
            "diagnosis_category": "security_finding",
            "diagnosis_confidence": 0.85,
            "affected_files": [],
            "evidence": "Security remediation run started.",
            "current_patch": None,
            "guardrail_passed": True,
            "guardrail_error": None,
            "rejection_memory_context": "",
            "current_attempt": 0,
            "max_attempts": 3,
            "patch_history": [],
            "test_passed": False,
            "test_output": "",
            "security_findings": [],
            "active_finding_id": None,
            "attacker_assessment": None,
            "defender_a_proposal": None,
            "defender_b_proposal": None,
            "debate_history": [],
            "judge_decision": None,
            "security_remediation_round": 1,
            "max_security_rounds": 3,
            "final_outcome": "pending",
            "pr_link": None,
            "pr_branch": None,
            "summary_notes": "",
            "agent_execution_log": [],
        }
        background_tasks.add_task(run_security_workflow_background, initial_sec_state)
    else:
        initial_func_state: AegisAgentState = {
            "incident_id": run_id,
            "repo": normalized_repo,
            "commit_sha": commit_sha,
            "branch": branch,
            "run_id": run_id,
            "raw_logs": clean_logs,
            "cleaned_logs": "",
            "is_flaky_ignored": False,
            "flaky_reason": None,
            "diagnosis_category": None,
            "diagnosis_confidence": 0.0,
            "affected_files": [],
            "evidence": "",
            "current_patch": None,
            "guardrail_passed": True,
            "guardrail_error": None,
            "rejection_memory_context": "",
            "current_attempt": 0,
            "max_attempts": 3,
            "patch_history": [],
            "test_passed": False,
            "test_output": "",
            "security_findings": [],
            "active_finding_id": None,
            "attacker_assessment": None,
            "defender_a_proposal": None,
            "defender_b_proposal": None,
            "debate_history": [],
            "judge_decision": None,
            "security_remediation_round": 0,
            "max_security_rounds": 3,
            "final_outcome": "pending",
            "pr_link": None,
            "pr_branch": None,
            "summary_notes": "",
            "agent_execution_log": [],
        }
        background_tasks.add_task(run_agent_workflow_background, initial_func_state)

    logger.info(f"[{run_id}] Run initiated for {normalized_repo}@{branch} (Pipeline: {pipeline})")

    return JSONResponse(
        status_code=status.HTTP_202_ACCEPTED,
        content={
            "run_id": incident_record.id,
            "status": incident_record.final_outcome or "pending",
            "created_at": to_utc_iso(incident_record.timestamp) or to_utc_iso(datetime.now(timezone.utc)),
        }
    )


@app.get("/api/runs")
def list_runs(limit: int = 50, db: Session = Depends(get_db)):
    """
    Returns recent operational runs with run_id, repository, branch, run_type, status,
    commit_sha, current_stage, started_at, finished_at, and created_at, plus total.
    Excludes test fixtures, seed/demo rows, and benchmark records.
    """
    from sqlalchemy import or_
    op_filter = or_(Incident.origin.in_(OPERATIONAL_ORIGINS), Incident.origin.is_(None))
    total = db.query(Incident).filter(op_filter).count()
    incidents = db.query(Incident).filter(op_filter).order_by(Incident.timestamp.desc()).limit(limit).all()

    run_ids = [inc.id for inc in incidents]
    latest_stage_by_run: Dict[str, str] = {}
    if run_ids:
        evs = (
            db.query(ExecutionEvent.run_id, ExecutionEvent.stage, ExecutionEvent.seq)
            .filter(ExecutionEvent.run_id.in_(run_ids))
            .order_by(ExecutionEvent.seq.asc())
            .all()
        )
        for rid, stg, _ in evs:
            if stg:
                latest_stage_by_run[rid] = stg

    items = [
        {
            "run_id": inc.id,
            "repository": inc.repo,
            "branch": inc.branch or "main",
            "commit_sha": inc.commit_sha,
            "run_type": inc.pipeline if inc.pipeline in ("functional", "security") else (
                "security" if (inc.id.startswith("sec-") or inc.diagnosis_category == "security_finding") else "functional"
            ),
            "status": inc.final_outcome or "pending",
            "current_stage": latest_stage_by_run.get(inc.id),
            "origin": inc.origin or "dashboard_run",
            "started_at": to_utc_iso(inc.started_at),
            "finished_at": to_utc_iso(inc.finished_at),
            "created_at": to_utc_iso(inc.timestamp) or to_utc_iso(datetime.now(timezone.utc)),
        }
        for inc in incidents
    ]

    return {
        "total": total,
        "items": items,
    }


# ---------------------------------------------------------------------------
# 3b. Live Execution: GET /api/runs/{run_id}, events & event details
# ---------------------------------------------------------------------------

TERMINAL_OUTCOMES = {
    "completed", "passed", "failed", "escalated", "ignored_flaky",
    "remediated_locally", "pr_opened", "security_pr_opened",
    "security_escalated", "security_remediated_locally", "clean_scan", "error"
}


def _validate_run_id_param(run_id: str):
    """Validates run_id conforms to format rules. Raises 422 if invalid."""
    if not run_id or not isinstance(run_id, str):
        raise SpecificationAPIException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="INVALID_RUN_ID",
            message="This run ID is not valid."
        )
    trimmed = run_id.strip()
    if not re.match(r"^[a-zA-Z0-9_\-]+$", trimmed) or len(trimmed) > 64 or len(trimmed) < 3:
        raise SpecificationAPIException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="INVALID_RUN_ID",
            message="This run ID is not valid."
        )
    return trimmed


@app.get("/api/runs/{run_id}")
def get_run(run_id: str, db: Session = Depends(get_db)):
    """
    Returns run identity, status, timestamps, outcome, PR URL, and event write metrics.
    Returns 422 for invalid run ID and 404 for unknown run.
    """
    valid_id = _validate_run_id_param(run_id)
    inc = db.query(Incident).filter(Incident.id == valid_id).first()
    if not inc:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message="Run not found."
        )

    # Determine last event seq
    from sqlalchemy import func
    last_seq = db.query(func.max(ExecutionEvent.seq)).filter(ExecutionEvent.run_id == valid_id).scalar() or 0

    outcome_str = (inc.final_outcome or "pending").lower()
    is_terminal = outcome_str in TERMINAL_OUTCOMES

    # Outcome object
    outcome_label = None
    outcome_summary = None
    if is_terminal:
        if outcome_str in ("completed", "passed", "pr_opened", "remediated_locally", "security_pr_opened", "security_remediated_locally"):
            outcome_label = "Completed"
        elif outcome_str == "clean_scan":
            outcome_label = "Clean Scan"
        elif outcome_str in ("escalated", "security_escalated"):
            outcome_label = "Escalated"
        else:
            outcome_label = "Failed"
        outcome_summary = inc.notes or f"Remediation outcome: {outcome_label.lower()}."

    # Status label
    if not is_terminal and outcome_str in ("pending", "processing"):
        display_status = "running" if (inc.started_at or last_seq > 0) else "queued"
    else:
        display_status = outcome_str

    pipeline = inc.pipeline or ("security" if (inc.id.startswith("sec-") or inc.diagnosis_category == "security_finding") else "functional")
    run_type = "webhook" if (inc.raw_logs and "webhook" in inc.raw_logs.lower()) else "manual"

    return {
        "repository": inc.repo,
        "branch": inc.branch or "main",
        "pipeline": pipeline,
        "run_type": run_type,
        "status": display_status,
        "is_terminal": is_terminal,
        "created_at": to_utc_iso(inc.timestamp),
        "started_at": to_utc_iso(inc.started_at) if inc.started_at else (to_utc_iso(inc.timestamp) if last_seq > 0 else None),
        "finished_at": to_utc_iso(inc.finished_at) if inc.finished_at else (to_utc_iso(inc.timestamp) if is_terminal else None),
        "outcome": {
            "label": outcome_label,
            "summary": outcome_summary,
        },
        "pr_url": inc.pr_link,
        "pr_branch": inc.pr_branch,
        "pr_number": inc.pr_number,
        "pr_status": inc.pr_status,
        "max_attempts": inc.max_attempts or 3,
        "last_event_seq": last_seq,
        "failed_event_writes": inc.failed_event_writes or 0,
    }


@app.get("/api/runs/{run_id}/report")
def get_individual_run_report(run_id: str, db: Session = Depends(get_db)):
    """
    Returns the complete remediation report for a single run, including findings,
    persisted code changes (diff), validation outcomes, unresolved issues, and PR state.
    """
    valid_id = _validate_run_id_param(run_id)
    inc = db.query(Incident).filter(Incident.id == valid_id).first()
    if not inc:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message="Run not found."
        )

    pipeline = inc.pipeline if inc.pipeline in ("functional", "security") else (
        "security" if (inc.id.startswith("sec-") or inc.diagnosis_category == "security_finding") else "functional"
    )
    events = (
        db.query(ExecutionEvent)
        .filter(ExecutionEvent.run_id == valid_id)
        .order_by(ExecutionEvent.seq.asc())
        .all()
    )

    findings = []
    validation = {
        "existing_test_suite": "not_run",
        "regression_tests": "not_run",
        "functional_validation": "not_run",
        "security_validation": "not_run",
        "attacker_retest": "not_run",
        "sandbox_execution": "not_run",
    }
    unresolved_issues = []
    baseline_validation = None
    failed_attempts = 0
    tests_executed = 0

    for ev in events:
        det = ev.details if isinstance(ev.details, dict) else {}
        if ev.event_type == "finding_parsed":
            findings.append({
                "title": det.get("rule_id") or ev.title,
                "severity": det.get("severity") or "WARNING",
                "category": pipeline,
                "file_path": det.get("file_path"),
                "line": det.get("start_line"),
                "description": det.get("message") or ev.summary,
                "root_cause": det.get("cwe") or det.get("owasp"),
                "evidence": ev.summary,
                "resolution_status": (
                    "fixed"
                    if (inc.final_outcome or "").lower() in ("pr_opened", "remediated_locally", "security_pr_opened", "security_remediated_locally", "completed")
                    else "unresolved"
                ),
            })
        elif ev.event_type == "diagnosis_completed":
            findings.append({
                "title": det.get("root_cause_category") or ev.title,
                "severity": "MEDIUM",
                "category": "functional",
                "file_path": (det.get("affected_files") or [None])[0],
                "line": None,
                "description": ev.summary,
                "root_cause": det.get("diagnosis_category"),
                "evidence": det.get("evidence") or ev.summary,
                "resolution_status": (
                    "fixed"
                    if (inc.final_outcome or "").lower() in ("pr_opened", "remediated_locally", "completed")
                    else "unresolved"
                ),
            })
        elif ev.event_type in ("sandbox_tests_completed", "sandbox_tests"):
            tests_executed += int(det.get("tests_collected") or 0)
            st = "passed" if det.get("passed") is True else "failed"
            validation["existing_test_suite"] = st
            validation["sandbox_execution"] = st
            validation["functional_validation"] = st
        elif ev.event_type == "targeted_semgrep_validation":
            validation["security_validation"] = "passed" if det.get("cleared") is True else "failed"
        elif ev.event_type == "attacker_retest":
            raw_st = str(det.get("status") or "").upper()
            if raw_st == "PASS":
                validation["attacker_retest"] = "passed"
            elif raw_st == "FAIL":
                validation["attacker_retest"] = "failed"
            elif raw_st == "NOT_IMPLEMENTED":
                validation["attacker_retest"] = "not_implemented"
            elif raw_st == "ERROR":
                validation["attacker_retest"] = "error"
            else:
                validation["attacker_retest"] = "not_run"
        elif ev.event_type == "judge_decision":
            det_val = det.get("deterministic_validation") or {}
            if det_val:
                validation["sandbox_execution"] = "passed" if det_val.get("patch_applied") else "failed"
                validation["existing_test_suite"] = "passed" if det_val.get("unit_tests_passed") else "failed"
                validation["security_validation"] = "passed" if det_val.get("semgrep_cleared") else "failed"
                if validation["attacker_retest"] == "not_run":
                    validation["attacker_retest"] = "passed" if det_val.get("attacker_retest_passed") else "failed"
                if det_val.get("baseline_comparison") is not None:
                    baseline_validation = det_val.get("baseline_comparison")
                elif det_val.get("validation_level"):
                    baseline_validation = {"validation_level": det_val.get("validation_level")}
            if ev.status == "rejected":
                failed_attempts += 1
        elif ev.event_type == "reviewer_decision" and ev.status == "rejected":
            failed_attempts += 1
        elif ev.event_type == "escalated":
            unresolved_issues.append({
                "reason": det.get("reason") or ev.summary,
                "failed_validation": det.get("last_failed_validation"),
                "recommended_action": "Review the escalated finding and validation output before merging any manual fix.",
            })

    outcome_low = (inc.final_outcome or "pending").lower()
    is_fixed = outcome_low in ("pr_opened", "remediated_locally", "security_pr_opened", "security_remediated_locally", "completed")
    has_patch = bool(inc.patch_diff and inc.patch_diff.strip())
    from backend.github.pr_manager import build_remediation_branch_name
    remediation_branch = inc.pr_branch or build_remediation_branch_name(inc.id, pipeline)

    return {
        "run_id": inc.id,
        "repository": inc.repo,
        "base_branch": inc.branch or "main",
        "base_commit_sha": inc.commit_sha,
        "pipeline": pipeline,
        "remediation_branch": remediation_branch,
        "started_at": to_utc_iso(inc.started_at),
        "finished_at": to_utc_iso(inc.finished_at),
        "final_outcome": inc.final_outcome or "pending",
        "summary": {
            "total_findings": len(findings),
            "functional_findings": sum(1 for f in findings if f["category"] == "functional"),
            "security_findings": sum(1 for f in findings if f["category"] == "security"),
            "fixed_findings": len(findings) if is_fixed else 0,
            "unresolved_findings": 0 if is_fixed else len(findings),
            "failed_attempts": failed_attempts,
            "escalated_findings": len(unresolved_issues),
            "files_modified": inc.affected_files,
            "tests_executed": tests_executed,
            "validation_result": "passed" if is_fixed else ("failed" if failed_attempts > 0 else "not_run"),
            "attacker_retest_result": validation["attacker_retest"],
            "pr_status": inc.pr_status or ("created" if inc.pr_link else ("ready" if (is_fixed and has_patch) else "none")),
        },
        "findings": findings,
        "patch_diff": inc.patch_diff if has_patch else None,
        "validation": validation,
        "baseline_validation": baseline_validation,
        "unresolved_issues": unresolved_issues,
        "pull_request": {
            "pr_number": inc.pr_number,
            "pr_url": inc.pr_link,
            "source_branch": remediation_branch,
            "target_branch": inc.branch or "main",
            "status": inc.pr_status or ("created" if inc.pr_link else ("ready" if (is_fixed and has_patch) else "none")),
            "can_create": bool(is_fixed and has_patch and not inc.pr_link),
            "message": inc.notes,
        },
    }


@app.post("/api/runs/{run_id}/pull-request")
def create_run_pull_request(run_id: str, db: Session = Depends(get_db)):
    """
    User-triggered idempotent Pull Request creation from a validated remediation run.
    Never auto-merges and never pushes directly to the base branch.
    """
    valid_id = _validate_run_id_param(run_id)
    inc = db.query(Incident).filter(Incident.id == valid_id).first()
    if not inc:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message="Run not found."
        )

    pipeline = inc.pipeline if inc.pipeline in ("functional", "security") else (
        "security" if (inc.id.startswith("sec-") or inc.diagnosis_category == "security_finding") else "functional"
    )

    if inc.pr_link:
        return {
            "status": "created",
            "pr_url": inc.pr_link,
            "pr_number": inc.pr_number,
            "remediation_branch": inc.pr_branch,
            "target_branch": inc.branch or "main",
            "message": "Pull request already exists for this run.",
        }

    outcome_low = (inc.final_outcome or "").lower()
    if outcome_low not in ("pr_opened", "remediated_locally", "security_pr_opened", "security_remediated_locally", "completed", "passed"):
        raise SpecificationAPIException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="NO_VALIDATED_PATCH",
            message="Pull requests can only be created from runs with a validated remediation patch."
        )

    if not inc.patch_diff or not inc.patch_diff.strip():
        raise SpecificationAPIException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            code="NO_VALIDATED_PATCH",
            message="No persisted validated patch diff is available for this run."
        )

    from backend.github.pr_manager import deliver_remediation_branch_and_pr
    title = f"AegisCI {pipeline} remediation for {inc.id}"
    description = (
        f"### AegisCI Validated Remediation\n\n"
        f"- **Run ID**: `{inc.id}`\n"
        f"- **Pipeline**: `{pipeline}`\n"
        f"- **Base Branch**: `{inc.branch or 'main'}` (`{inc.commit_sha}`)\n"
        f"- **Summary**: {inc.notes or 'Validated patch ready for human review.'}\n\n"
        f"> Human review and explicit merge approval are required.\n"
    )
    res = deliver_remediation_branch_and_pr(
        repo_name=inc.repo,
        run_id=inc.id,
        pipeline=pipeline,
        title=title,
        description=description,
        patch_diff=inc.patch_diff,
        base_branch=inc.branch or "main",
        base_commit_sha=inc.commit_sha,
    )

    inc.pr_branch = res.get("remediation_branch")
    inc.pr_status = res.get("status")
    if res.get("status") == "created" and res.get("pr_url"):
        inc.pr_link = res["pr_url"]
        inc.pr_number = res.get("pr_number")
        db.commit()
        from backend.services.event_recorder import record_execution_event
        record_execution_event(
            run_id=inc.id,
            event_type="pr_created",
            stage="resolution",
            agent="system",
            status="passed",
            title="Created pull request",
            summary=f"Pull request #{inc.pr_number} opened at {inc.pr_link}",
            details={"pr_url": inc.pr_link, "pr_number": inc.pr_number, "pr_branch": inc.pr_branch},
        )
        return JSONResponse(
            status_code=status.HTTP_201_CREATED,
            content={
                "status": "created",
                "pr_url": inc.pr_link,
                "pr_number": inc.pr_number,
                "remediation_branch": inc.pr_branch,
                "target_branch": inc.branch or "main",
                "message": res.get("message"),
            },
        )

    db.commit()
    err_code = (
        "GITHUB_PERMISSION_DENIED"
        if res.get("status") == "permission_denied"
        else ("BASE_BRANCH_DIVERGED" if res.get("status") == "diverged" else "PR_CREATION_FAILED")
    )
    raise SpecificationAPIException(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        code=err_code,
        message=res.get("message") or "Could not create pull request.",
    )


@app.get("/api/runs/{run_id}/events")
def get_run_events(
    run_id: str,
    after_seq: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db)
):
    """
    Returns timeline events in ascending seq order starting after after_seq.
    Max limit is capped at 500. Returns 422 for invalid run ID and 404 for unknown run.
    """
    valid_id = _validate_run_id_param(run_id)
    inc = db.query(Incident).filter(Incident.id == valid_id).first()
    if not inc:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message="Run not found."
        )

    capped_limit = min(max(1, limit), 500)
    events_query = (
        db.query(ExecutionEvent)
        .filter(ExecutionEvent.run_id == valid_id, ExecutionEvent.seq > after_seq)
        .order_by(ExecutionEvent.seq.asc())
        .limit(capped_limit + 1)
        .all()
    )

    has_more = len(events_query) > capped_limit
    events = events_query[:capped_limit]
    next_after_seq = events[-1].seq if events else after_seq

    items = [
        {
            "seq": ev.seq,
            "event_id": ev.id,
            "created_at": to_utc_iso(ev.created_at),
            "event_type": ev.event_type,
            "stage": ev.stage,
            "agent": ev.agent,
            "attempt": ev.attempt,
            "round": ev.round,
            "status": ev.status,
            "title": ev.title,
            "summary": ev.summary,
            "has_details": bool(ev.details),
        }
        for ev in events
    ]

    return {
        "events": items,
        "next_after_seq": next_after_seq,
        "has_more": has_more,
    }


@app.get("/api/runs/{run_id}/events/{seq}")
def get_run_event_detail(
    run_id: str,
    seq: int,
    db: Session = Depends(get_db)
):
    """
    Returns full details for a specific event seq within a run.
    Returns 404 if the seq does not belong to this run.
    """
    valid_id = _validate_run_id_param(run_id)
    inc = db.query(Incident).filter(Incident.id == valid_id).first()
    if not inc:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message="Run not found."
        )

    ev = (
        db.query(ExecutionEvent)
        .filter(ExecutionEvent.run_id == valid_id, ExecutionEvent.seq == seq)
        .first()
    )
    if not ev:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="EVENT_NOT_FOUND",
            message=f"Event #{seq} does not belong to run {valid_id}."
        )

    return {
        "seq": ev.seq,
        "event_id": ev.id,
        "run_id": ev.run_id,
        "created_at": ev.created_at.isoformat() if ev.created_at else None,
        "event_type": ev.event_type,
        "stage": ev.stage,
        "agent": ev.agent,
        "attempt": ev.attempt,
        "round": ev.round,
        "status": ev.status,
        "title": ev.title,
        "summary": ev.summary,
        "details": scrub_data(ev.details) if ev.details else None,
        "truncated": ev.truncated,
        "error": ev.error,
    }


# ---------------------------------------------------------------------------
# 3b. Escalations: list, detail, attempts & human resolution
# ---------------------------------------------------------------------------

from fastapi import Body, Header, Query
from backend.services.escalation_service import (
    EscalationServiceError,
    list_escalations as svc_list_escalations,
    get_escalation_detail as svc_get_escalation_detail,
    get_escalation_attempts as svc_get_escalation_attempts,
    validate_and_create_resolution as svc_validate_and_create_resolution,
)


@app.exception_handler(EscalationServiceError)
def escalation_service_exception_handler(request: Request, exc: EscalationServiceError):
    content: Dict[str, Any] = {"error": {"code": exc.code, "message": exc.message}}
    if exc.data:
        content.update(exc.data)
    return JSONResponse(status_code=exc.status_code, content=content)


@app.get("/api/escalations")
def get_escalations_list(
    status_filter: str = Query("all", alias="status"),
    pipeline: str = Query("all"),
    sort: str = Query("newest"),
    limit: int = Query(50, ge=1, le=100),
    cursor: Optional[str] = Query(None),
    db: Session = Depends(get_db),
):
    return svc_list_escalations(
        db=db,
        status_filter=status_filter,
        pipeline_filter=pipeline,
        sort_order=sort,
        limit=limit,
        cursor=cursor,
    )


@app.get("/api/escalations/{incident_id}")
def get_escalation_by_id(
    incident_id: str,
    db: Session = Depends(get_db),
):
    valid_id = _validate_run_id_param(incident_id)
    detail = svc_get_escalation_detail(db, valid_id)
    if not detail:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message="Incident not found or not escalated.",
        )
    return detail


@app.get("/api/escalations/{incident_id}/attempts")
def get_escalation_attempt_history(
    incident_id: str,
    db: Session = Depends(get_db),
):
    valid_id = _validate_run_id_param(incident_id)
    attempts_data = svc_get_escalation_attempts(db, valid_id)
    if not attempts_data:
        raise SpecificationAPIException(
            status_code=status.HTTP_404_NOT_FOUND,
            code="NOT_FOUND",
            message="Incident not found or not escalated.",
        )
    return attempts_data


@app.post("/api/escalations/{incident_id}/resolution")
def post_escalation_resolution(
    incident_id: str,
    payload: Dict[str, Any] = Body(...),
    idempotency_key: Optional[str] = Header(None, alias="Idempotency-Key"),
    db: Session = Depends(get_db),
):
    valid_id = _validate_run_id_param(incident_id)
    status_code, result = svc_validate_and_create_resolution(
        db=db,
        incident_id=valid_id,
        note_raw=payload.get("note") if isinstance(payload, dict) else None,
        reference_url_raw=payload.get("reference_url") if isinstance(payload, dict) else None,
        idempotency_key=idempotency_key,
    )
    return JSONResponse(status_code=status_code, content=result)


# ---------------------------------------------------------------------------
# 3c. Report: evaluations, metrics, evidence & PDF export
# ---------------------------------------------------------------------------

from fastapi.responses import Response
from backend.services.report_service import (
    ReportServiceError,
    list_available_evaluations as svc_list_evaluations,
    get_evaluation_report as svc_get_evaluation_report,
)
from backend.services.pdf_generator import generate_pdf_bytes


@app.exception_handler(ReportServiceError)
def report_service_exception_handler(request: Request, exc: ReportServiceError):
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": {"code": exc.code, "message": exc.message}},
    )


@app.get("/api/reports/evaluations")
def get_report_evaluations(db: Session = Depends(get_db)):
    return {"evaluations": svc_list_evaluations(db)}


@app.get("/api/reports/evaluations/{evaluation_id}")
def get_report_evaluation_detail(
    evaluation_id: str,
    eligibility: str = Query("all"),
    type_filter: str = Query("all", alias="type"),
    outcome: str = Query("all"),
    escalation: str = Query("all"),
    sort: str = Query("scenario"),
    dir: str = Query("asc"),
    db: Session = Depends(get_db),
):
    return svc_get_evaluation_report(
        db=db,
        evaluation_id=evaluation_id,
        eligibility_filter=eligibility,
        type_filter=type_filter,
        outcome_filter=outcome,
        escalation_filter=escalation,
        sort_col=sort,
        sort_dir=dir,
    )


@app.get("/api/reports/evaluations/{evaluation_id}/pdf")
def get_report_evaluation_pdf(
    evaluation_id: str,
    db: Session = Depends(get_db),
):
    report = svc_get_evaluation_report(db=db, evaluation_id=evaluation_id)
    if report.get("eligible_scenarios", 0) <= 0:
        raise ReportServiceError(
            status_code=422,
            code="EMPTY_ELIGIBLE_SCOPE",
            message="Export is unavailable: this scope has no eligible records.",
        )
    try:
        pdf_bytes = generate_pdf_bytes(report)
    except Exception as exc:
        raise ReportServiceError(
            status_code=500,
            code="PDF_GENERATION_FAILED",
            message=f"Could not generate the PDF: {str(exc)}",
        )
    safe_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", report["evaluation_id"])
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="aegis-report-{safe_id}.pdf"'
        },
    )



# ---------------------------------------------------------------------------
# 4. Monitors: GET /api/monitors & PUT /api/monitors
# ---------------------------------------------------------------------------

class MonitorUpdateRequest(BaseModel):
    repository: str
    branch: Optional[str] = "main"
    enabled: bool


@app.get("/api/monitors")
def get_monitors(
    repository: Optional[str] = None,
    branch: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Returns current monitor state for a repository and branch, or lists all monitors.
    """
    query = db.query(RepoMonitor)
    if repository:
        normalized, b_url = parse_and_normalize_repository(repository)
        query = query.filter(RepoMonitor.repo == normalized)
        target_branch = b_url or branch
        if target_branch:
            query = query.filter(RepoMonitor.branch == target_branch.strip())
            m = query.first()
            if not m:
                return {
                    "repository": normalized,
                    "branch": target_branch.strip(),
                    "enabled": False,
                    "status": "inactive",
                    "hook_id": None,
                    "hook_url": None,
                    "last_error": None,
                }
            return {
                "repository": m.repo,
                "branch": m.branch,
                "enabled": bool(m.enabled),
                "status": m.status,
                "hook_id": m.webhook_id,
                "hook_url": m.webhook_url,
                "last_error": m.status_detail,
            }

    monitors = query.order_by(RepoMonitor.updated_at.desc()).all()
    return [
        {
            "repository": m.repo,
            "branch": m.branch,
            "enabled": bool(m.enabled),
            "status": m.status,
            "hook_id": m.webhook_id,
            "hook_url": m.webhook_url,
            "last_error": m.status_detail,
        }
        for m in monitors
    ]


@app.put("/api/monitors")
def set_monitor(
    payload: MonitorUpdateRequest,
    db: Session = Depends(get_db)
):
    """
    Idempotently configures repository push monitoring for a given repository and branch.
    Reuses existing GitHub webhooks by URL; cleans up webhook only when no other branch is enabled.
    """
    normalized_repo, b_url = parse_and_normalize_repository(payload.repository)
    branch = b_url or payload.branch or "main"
    branch = branch.strip()
    validate_branch_name(branch)

    owner, repo_name = normalized_repo.split("/")
    token = os.getenv("GITHUB_TOKEN")
    webhook_secret = os.getenv("GITHUB_WEBHOOK_SECRET") or os.getenv("AEGIS_WEBHOOK_SECRET", "")
    target_webhook_url = os.getenv("PUBLIC_WEBHOOK_URL") or os.getenv("AEGIS_WEBHOOK_URL", "http://localhost:8000/api/webhook/github")

    monitor = db.query(RepoMonitor).filter(
        RepoMonitor.repo == normalized_repo,
        RepoMonitor.branch == branch
    ).first()

    if payload.enabled:
        # Check / configure GitHub webhook
        hook_id = None
        hook_error = None
        hook_status = "active"

        if token:
            headers = {
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github.v3+json",
                "User-Agent": "AegisCI-Monitor",
            }
            # List existing repository hooks: GET /repos/{owner}/{repo}/hooks
            try:
                list_res = requests.get(f"https://api.github.com/repos/{owner}/{repo_name}/hooks", headers=headers, timeout=8)
                if list_res.status_code == 200:
                    hooks = list_res.json()
                    for h in hooks:
                        if h.get("config", {}).get("url") == target_webhook_url:
                            hook_id = str(h["id"])
                            break

                # Create hook if none matched: POST /repos/{owner}/{repo}/hooks
                if not hook_id:
                    create_payload = {
                        "name": "web",
                        "active": True,
                        "events": ["push"],
                        "config": {
                            "url": target_webhook_url,
                            "content_type": "json",
                            "secret": webhook_secret,
                        }
                    }
                    create_res = requests.post(f"https://api.github.com/repos/{owner}/{repo_name}/hooks", json=create_payload, headers=headers, timeout=8)
                    if create_res.status_code in (200, 201):
                        hook_id = str(create_res.json().get("id"))
                    else:
                        hook_status = "failed"
                        hook_error = f"GitHub webhook creation failed (HTTP {create_res.status_code}): {create_res.text[:150]}"
            except Exception as e:
                hook_status = "failed"
                hook_error = f"GitHub webhook API error: {str(e)}"
        else:
            hook_status = "failed"
            hook_error = "GITHUB_TOKEN is missing on backend server. Cannot register GitHub webhook."

        if not monitor:
            monitor = RepoMonitor(
                repo=normalized_repo,
                branch=branch,
                enabled=(hook_status == "active"),
                status=hook_status,
                webhook_id=hook_id,
                webhook_url=target_webhook_url if hook_id else None,
                status_detail=hook_error,
            )
            db.add(monitor)
        else:
            monitor.enabled = (hook_status == "active")
            monitor.status = hook_status
            monitor.webhook_id = hook_id or monitor.webhook_id
            monitor.webhook_url = target_webhook_url if hook_id else monitor.webhook_url
            monitor.status_detail = hook_error

        db.commit()
        db.refresh(monitor)

        return {
            "repository": monitor.repo,
            "branch": monitor.branch,
            "enabled": bool(monitor.enabled),
            "status": monitor.status,
            "hook_id": monitor.webhook_id,
            "hook_url": monitor.webhook_url,
            "last_error": monitor.status_detail,
        }

    else:
        # Disabling monitor
        if monitor:
            monitor.enabled = False
            monitor.status = "inactive"

            # Disabling one branch removes the hook only when no other enabled branch uses it
            other_enabled = db.query(RepoMonitor).filter(
                RepoMonitor.repo == normalized_repo,
                RepoMonitor.branch != branch,
                RepoMonitor.enabled == True
            ).first()

            if not other_enabled and monitor.webhook_id and token:
                try:
                    headers = {
                        "Authorization": f"Bearer {token}",
                        "Accept": "application/vnd.github.v3+json",
                        "User-Agent": "AegisCI-Monitor",
                    }
                    del_res = requests.delete(
                        f"https://api.github.com/repos/{owner}/{repo_name}/hooks/{monitor.webhook_id}",
                        headers=headers,
                        timeout=8
                    )
                    if del_res.status_code in (200, 204):
                        monitor.webhook_id = None
                except Exception as e:
                    logger.warning(f"Could not delete GitHub webhook: {e}")

            db.commit()
            db.refresh(monitor)
            return {
                "repository": monitor.repo,
                "branch": monitor.branch,
                "enabled": False,
                "status": "inactive",
                "hook_id": monitor.webhook_id,
                "hook_url": monitor.webhook_url,
                "last_error": None,
            }

        return {
            "repository": normalized_repo,
            "branch": branch,
            "enabled": False,
            "status": "inactive",
            "hook_id": None,
            "hook_url": None,
            "last_error": None,
        }


# ---------------------------------------------------------------------------
# 5. Webhook Intake: POST /api/webhook/github
# ---------------------------------------------------------------------------

@app.post("/api/webhook/github")
async def handle_github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    x_hub_signature_256: Optional[str] = Header(None, alias="X-Hub-Signature-256"),
    x_github_event: Optional[str] = Header(None, alias="X-GitHub-Event"),
):
    """
    Receives incoming GitHub webhooks.
    Verifies HMAC-SHA256 signature, filters by enabled monitors, and initiates remediation.
    """
    body_bytes = await request.body()

    # Verify HMAC-SHA256 signature
    secret = os.getenv("GITHUB_WEBHOOK_SECRET") or os.getenv("AEGIS_WEBHOOK_SECRET")
    if secret:
        if not x_hub_signature_256:
            raise HTTPException(status_code=401, detail="Missing X-Hub-Signature-256 header.")
        if not verify_github_webhook_signature(body_bytes, x_hub_signature_256):
            raise HTTPException(status_code=401, detail="Invalid X-Hub-Signature-256 webhook signature.")

    if x_github_event != "push":
        return {"status": "ignored", "reason": f"Event '{x_github_event}' is not handled."}

    try:
        payload = json.loads(body_bytes.decode("utf-8"))
    except Exception:
        raise HTTPException(status_code=400, detail="Malformed JSON payload.")

    repo_full_name = payload.get("repository", {}).get("full_name")
    ref = payload.get("ref", "")
    branch = ref.replace("refs/heads/", "") if ref.startswith("refs/heads/") else ref

    if not repo_full_name or not branch:
        return {"status": "ignored", "reason": "Missing repository or branch reference."}

    # Filter deliveries against enabled monitors
    monitor = db.query(RepoMonitor).filter(
        RepoMonitor.repo == repo_full_name,
        RepoMonitor.branch == branch,
        RepoMonitor.enabled == True
    ).first()

    if not monitor:
        logger.info(f"Ignored push event: no enabled monitor registered for {repo_full_name}@{branch}")
        return {"status": "ignored", "reason": f"No enabled monitor for {repo_full_name}@{branch}"}

    commit_sha = payload.get("after") or "head"
    incident_id = f"inc-{uuid.uuid4().hex[:8]}"
    run_id = f"run-{uuid.uuid4().hex[:6]}"

    incident = Incident(
        id=incident_id,
        repo=repo_full_name,
        commit_sha=commit_sha,
        branch=branch,
        run_id=run_id,
        raw_logs=f"Push event delivered via GitHub webhook for {repo_full_name}@{branch}",
        final_outcome="processing",
    )
    db.add(incident)
    db.commit()

    initial_state = {
        "incident_id": incident_id,
        "repo": repo_full_name,
        "commit_sha": commit_sha,
        "branch": branch,
        "run_id": run_id,
        "raw_logs": incident.raw_logs,
        "cleaned_logs": "",
        "is_flaky_ignored": False,
        "flaky_reason": None,
        "diagnosis_category": None,
        "diagnosis_confidence": 0.0,
        "affected_files": [],
        "evidence": "",
        "current_patch": None,
        "guardrail_passed": True,
        "guardrail_error": None,
        "rejection_memory_context": "",
        "current_attempt": 0,
        "max_attempts": 3,
        "patch_history": [],
        "test_passed": False,
        "test_output": "",
        "security_findings": [],
        "active_finding_id": None,
        "attacker_assessment": None,
        "defender_a_proposal": None,
        "defender_b_proposal": None,
        "debate_history": [],
        "judge_decision": None,
        "security_remediation_round": 0,
        "max_security_rounds": 3,
        "final_outcome": "processing",
        "pr_link": None,
        "pr_branch": None,
        "summary_notes": "",
        "agent_execution_log": [],
    }
    background_tasks.add_task(run_agent_workflow_background, initial_state)
    logger.info(f"[{incident_id}] Dispatched remediation for monitored push on {repo_full_name}@{branch}")

    return {"status": "dispatched", "incident_id": incident_id, "run_id": run_id}




@app.post("/known-failures")
def add_known_failure(payload: KnownFailureCreate, db: Session = Depends(get_db)):
    """Add a known flaky test signature for Build-Monitor triage."""
    kf = KnownFailure(
        signature=payload.signature,
        category=payload.category,
        reason=payload.reason,
    )
    db.add(kf)
    db.commit()
    db.refresh(kf)
    return {"id": kf.id, "signature": kf.signature, "reason": kf.reason}


# ---------------------------------------------------------------------------
# Security / Semgrep Intake Endpoint
# ---------------------------------------------------------------------------

class SecurityIncidentCreate(BaseModel):
    repo: str = Field(default="local/AegisCI")
    commit_sha: str = Field(default="head")
    branch: str = Field(default="main")
    run_id: Optional[str] = Field(default=None)
    semgrep_json: Dict[str, Any] = Field(..., description="Raw Semgrep JSON output dict")


def run_security_workflow_background(initial_state: AegisAgentState):
    """Background worker that runs Semgrep scan (when findings not pre-ingested) and the security debate LangGraph."""
    from backend.agents.security_graph import security_graph  # noqa: PLC0415
    from backend.services.event_recorder import record_execution_event
    from backend.services.security_scanner import (
        SecurityScanError,
        checkout_repository_snapshot,
        run_semgrep_scan,
    )

    incident_id = initial_state["incident_id"]
    repo = initial_state.get("repo", "")
    branch = initial_state.get("branch", "main")
    commit_sha = initial_state.get("commit_sha", "head")
    created_workspace_dir: Optional[str] = None

    logger.info(f"[{incident_id}] Starting security remediation worker for {repo}@{branch}...")
    try:
        findings = initial_state.get("security_findings") or []

        # Run real Semgrep scan when findings were not pre-ingested (e.g. website SECURITY run)
        if not findings:
            record_execution_event(
                run_id=incident_id,
                event_type="semgrep_scan_started",
                stage="scan",
                agent="semgrep",
                status="running",
                title="Semgrep security scan started",
                summary=f"Cloning {repo}@{branch} into isolated workspace and executing Semgrep static analysis.",
            )

            ws_dir = initial_state.get("workspace_dir")
            if not ws_dir:
                snap = checkout_repository_snapshot(repo, branch, commit_sha=commit_sha)
                ws_dir = snap["workspace_dir"]
                created_workspace_dir = ws_dir
                if snap.get("commit_sha"):
                    commit_sha = snap["commit_sha"]
                    initial_state["commit_sha"] = commit_sha
                    db_sha = SessionLocal()
                    try:
                        inc_row = db_sha.query(Incident).filter(Incident.id == incident_id).first()
                        if inc_row:
                            inc_row.commit_sha = commit_sha
                            db_sha.commit()
                    finally:
                        db_sha.close()

            scan_res = run_semgrep_scan(ws_dir)
            scan_status = scan_res["status"]

            if scan_status in ("SCANNER_NOT_AVAILABLE", "SCAN_TIMEOUT", "SCAN_ERROR", "SCAN_INVALID_OUTPUT"):
                err_msg = scan_res.get("error_message") or f"Semgrep failed with status {scan_status}"
                record_execution_event(
                    run_id=incident_id,
                    event_type="semgrep_scan_completed",
                    stage="scan",
                    agent="semgrep",
                    status="failed",
                    title="Semgrep security scan failed",
                    summary=err_msg,
                    error=err_msg,
                    details={"scan_status": scan_status},
                )
                raise SecurityScanError(scan_status, err_msg)

            if scan_status == "CLEAN_SCAN":
                clean_msg = (
                    f"Semgrep scan completed on {repo}@{branch} "
                    f"(commit {commit_sha[:8]}) with 0 actionable findings."
                )
                record_execution_event(
                    run_id=incident_id,
                    event_type="semgrep_scan_completed",
                    stage="scan",
                    agent="semgrep",
                    status="passed",
                    title="Semgrep scan completed (0 findings)",
                    summary=clean_msg,
                    details={"scan_status": "CLEAN_SCAN", "findings_count": 0, "commit_sha": commit_sha},
                )
                record_execution_event(
                    run_id=incident_id,
                    event_type="final_outcome",
                    stage="resolution",
                    agent="semgrep",
                    status="clean_scan",
                    title="Clean scan: no vulnerabilities detected",
                    summary=clean_msg,
                    details={"outcome": "clean_scan", "findings_count": 0, "commit_sha": commit_sha},
                )
                db_clean = SessionLocal()
                try:
                    inc_row = db_clean.query(Incident).filter(Incident.id == incident_id).first()
                    if inc_row:
                        inc_row.final_outcome = "clean_scan"
                        inc_row.finished_at = datetime.now(timezone.utc)
                        inc_row.notes = clean_msg
                        db_clean.commit()
                finally:
                    db_clean.close()
                logger.info(f"[{incident_id}] Security scan clean (0 findings).")
                return

            # FINDINGS_DETECTED
            findings = scan_res["findings"]
            rule_ids = [f.get("rule_id") for f in findings]
            record_execution_event(
                run_id=incident_id,
                event_type="semgrep_scan_completed",
                stage="scan",
                agent="semgrep",
                status="passed",
                title=f"Semgrep scan completed ({len(findings)} finding(s))",
                summary=f"Detected {len(findings)} security finding(s) on {repo}@{branch} ({commit_sha[:8]}).",
                details={
                    "scan_status": "FINDINGS_DETECTED",
                    "findings_count": len(findings),
                    "rule_ids": rule_ids,
                    "commit_sha": commit_sha,
                },
            )
            initial_state["security_findings"] = findings
            initial_state["active_finding_id"] = findings[0]["id"]
            initial_state["workspace_dir"] = ws_dir
            initial_state["affected_files"] = list({f.get("file_path") for f in findings if f.get("file_path")})

        final_state = security_graph.invoke(initial_state)
        outcome = final_state.get("final_outcome", "unknown")
        logger.info(f"[{incident_id}] Security pipeline finished: {outcome}")

        db_done = SessionLocal()
        try:
            inc_row = db_done.query(Incident).filter(Incident.id == incident_id).first()
            if inc_row:
                inc_row.final_outcome = outcome
                inc_row.finished_at = inc_row.finished_at or datetime.now(timezone.utc)
                inc_row.attempts_made = final_state.get("security_remediation_round", inc_row.attempts_made or 0)
                if final_state.get("current_patch"):
                    inc_row.patch_diff = final_state.get("current_patch")
                if final_state.get("pr_link"):
                    inc_row.pr_link = final_state.get("pr_link")
                    inc_row.pr_status = "created"
                elif inc_row.patch_diff and outcome in ("security_remediated_locally", "security_pr_opened", "completed"):
                    inc_row.pr_status = "ready"
                if final_state.get("pr_branch"):
                    inc_row.pr_branch = final_state.get("pr_branch")
                if final_state.get("summary_notes"):
                    inc_row.notes = final_state.get("summary_notes")
                if initial_state.get("affected_files") and not inc_row.affected_files:
                    inc_row.affected_files = initial_state.get("affected_files")
                db_done.commit()
        finally:
            db_done.close()
    except Exception as e:
        logger.error(f"[{incident_id}] Security pipeline error: {e}", exc_info=True)
        db = SessionLocal()
        try:
            inc = db.query(Incident).filter(Incident.id == incident_id).first()
            if inc:
                inc.final_outcome = "error"
                inc.finished_at = datetime.now(timezone.utc)
                inc.notes = f"Security pipeline error: {str(e)}"
                db.commit()
        finally:
            db.close()
        try:
            record_execution_event(
                run_id=incident_id,
                event_type="run_failed",
                stage="pipeline",
                agent="system",
                status="failed",
                title="Security pipeline failed",
                summary=f"Security pipeline error: {str(e)}",
                error=str(e),
            )
        except Exception:
            logger.exception(f"[{incident_id}] Failed to record security run_failed execution event")
    finally:
        if created_workspace_dir and os.path.isdir(created_workspace_dir):
            import shutil
            shutil.rmtree(created_workspace_dir, ignore_errors=True)


@app.post("/security-incident", response_model=IncidentResponse)
def report_security_incident(
    payload: SecurityIncidentCreate,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
):
    """
    Receives Semgrep JSON output, parses findings, records an incident, and
    launches the security debate workflow asynchronously.
    """
    findings = parse_semgrep_json(payload.semgrep_json)
    if not findings:
        raise HTTPException(status_code=422, detail="No actionable security findings in Semgrep output.")

    incident_id = f"sec-{uuid.uuid4().hex[:8]}"
    run_id = payload.run_id or f"run-{uuid.uuid4().hex[:6]}"

    incident_record = Incident(
        id=incident_id,
        repo=payload.repo,
        commit_sha=payload.commit_sha,
        branch=payload.branch,
        run_id=run_id,
        raw_logs=f"Security findings: {len(findings)} from Semgrep",
        final_outcome="processing",
    )
    db.add(incident_record)
    db.commit()

    # Use first finding as the active one (each finding should ideally be a separate incident)
    active = findings[0]
    findings_dicts = [f.model_dump() for f in findings]

    initial_state: AegisAgentState = {
        "incident_id": incident_id,
        "repo": payload.repo,
        "commit_sha": payload.commit_sha,
        "branch": payload.branch,
        "run_id": run_id,
        "raw_logs": "",
        "cleaned_logs": "",
        "is_flaky_ignored": False,
        "flaky_reason": None,
        "diagnosis_category": "security_finding",
        "diagnosis_confidence": 0.9,
        "affected_files": [active.file_path],
        "evidence": active.message,
        "current_patch": None,
        "guardrail_passed": True,
        "guardrail_error": None,
        "rejection_memory_context": "",
        "current_attempt": 0,
        "max_attempts": 3,
        "patch_history": [],
        "test_passed": False,
        "test_output": "",
        "security_findings": findings_dicts,
        "active_finding_id": active.id,
        "attacker_assessment": None,
        "defender_a_proposal": None,
        "defender_b_proposal": None,
        "debate_history": [],
        "judge_decision": None,
        "security_remediation_round": 1,
        "max_security_rounds": 3,
        "final_outcome": "processing",
        "pr_link": None,
        "pr_branch": None,
        "summary_notes": "",
        "agent_execution_log": [],
    }

    background_tasks.add_task(run_security_workflow_background, initial_state)
    logger.info(f"[{incident_id}] Security incident registered: {len(findings)} findings.")

    return IncidentResponse(
        incident_id=incident_id,
        status="processing",
        message=f"AegisCI security debate pipeline triggered for {len(findings)} finding(s).",
        repo=payload.repo,
        commit_sha=payload.commit_sha,
        branch=payload.branch,
    )


# ---------------------------------------------------------------------------
# Phase 3 Unified CI Run Results Intake Endpoint
# ---------------------------------------------------------------------------

class CIRunResultPayload(BaseModel):
    repo: str = Field(default="local/AegisCI", description="Repository name owner/repo")
    commit_sha: str = Field(default="head", description="Commit SHA that triggered CI")
    branch: str = Field(default="main", description="Branch name")
    run_id: str = Field(..., description="Unique CI run or job ID")
    event_name: Optional[str] = Field(default="push", description="Trigger event (push, pull_request, workflow_dispatch)")
    test_passed: Optional[bool] = Field(default=None, description="Whether tests passed")
    build_exit_code: Optional[int] = Field(default=0, description="Build step exit code")
    test_exit_code: Optional[int] = Field(default=0, description="Test step exit code")
    logs: Optional[str] = Field(default="", description="Captured test or build logs")
    semgrep_json: Optional[Dict[str, Any]] = Field(default=None, description="Parsed Semgrep JSON output")
    artifacts: Optional[List[str]] = Field(default=None, description="List of generated artifact names")


class CIResultResponse(BaseModel):
    status: str
    message: str
    repo: str
    commit_sha: str
    run_id: str
    functional_incident_id: Optional[str] = None
    security_incident_id: Optional[str] = None
    duplicate: bool = False


def verify_webhook_secret(x_aegis_secret: Optional[str] = Header(None, alias="X-Aegis-Secret")):
    """
    Validates optional webhook secret header.
    If AEGIS_WEBHOOK_SECRET is set in environment, rejects unauthenticated requests.
    If not set, allows the request (convenient for local offline development).
    """
    expected_secret = os.getenv("AEGIS_WEBHOOK_SECRET")
    if expected_secret:
        if not x_aegis_secret or x_aegis_secret.strip() != expected_secret.strip():
            logger.warning("Rejected unauthorized CI webhook request: invalid or missing X-Aegis-Secret.")
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or missing X-Aegis-Secret header."
            )


@app.post("/ci/results", response_model=CIResultResponse)
def receive_ci_results(
    payload: CIRunResultPayload,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    _auth: None = Depends(verify_webhook_secret),
):
    """
    Phase 3 Unified CI Result Receiver:
    - Authenticates via X-Aegis-Secret header when AEGIS_WEBHOOK_SECRET is configured.
    - Sanitizes logs of secrets.
    - Performs idempotency checks to avoid duplicate workflow executions.
    - Routes build/test failures to the Functional Repair graph.
    - Routes Semgrep security findings to the Multi-Agent Security Debate graph.
    """
    repo = payload.repo
    commit_sha = payload.commit_sha
    branch = payload.branch
    run_id = payload.run_id
    clean_logs = scrub_secrets(payload.logs or "")

    logger.info(f"Received CI results for {repo}@{commit_sha} (Run ID: {run_id}, Event: {payload.event_name})")

    # Check for existing processed run (idempotency)
    existing = db.query(Incident).filter(
        Incident.run_id == run_id,
        Incident.commit_sha == commit_sha,
        Incident.final_outcome != "error",
    ).first()
    if existing:
        logger.info(f"CI run {run_id}@{commit_sha} was already registered (Incident {existing.id}). Skipping re-dispatch.")
        return CIResultResponse(
            status="already_processed",
            message=f"CI run {run_id} already registered with incident {existing.id}",
            repo=repo,
            commit_sha=commit_sha,
            run_id=run_id,
            functional_incident_id=existing.id if not existing.id.startswith("sec-") else None,
            security_incident_id=existing.id if existing.id.startswith("sec-") else None,
            duplicate=True,
        )

    functional_id = None
    security_id = None

    # 1. Determine if functional remediation is needed
    tests_failed = (
        payload.test_passed is False
        or (payload.test_exit_code is not None and payload.test_exit_code != 0)
        or (payload.build_exit_code is not None and payload.build_exit_code != 0)
        or ("FAILURES" in clean_logs)
        or ("FAILED" in clean_logs)
        or ("Error" in clean_logs and "test" in clean_logs.lower())
    )

    if tests_failed and clean_logs:
        functional_id = f"inc-{uuid.uuid4().hex[:8]}"
        inc_record = Incident(
            id=functional_id,
            repo=repo,
            commit_sha=commit_sha,
            branch=branch,
            run_id=run_id,
            raw_logs=clean_logs,
            final_outcome="processing",
        )
        db.add(inc_record)
        db.commit()

        initial_func_state: AegisAgentState = {
            "incident_id": functional_id,
            "repo": repo,
            "commit_sha": commit_sha,
            "branch": branch,
            "run_id": run_id,
            "raw_logs": clean_logs,
            "cleaned_logs": "",
            "is_flaky_ignored": False,
            "flaky_reason": None,
            "diagnosis_category": None,
            "diagnosis_confidence": 0.0,
            "affected_files": [],
            "evidence": "",
            "current_patch": None,
            "guardrail_passed": True,
            "guardrail_error": None,
            "rejection_memory_context": "",
            "current_attempt": 0,
            "max_attempts": 3,
            "patch_history": [],
            "test_passed": False,
            "test_output": "",
            "security_findings": [],
            "active_finding_id": None,
            "attacker_assessment": None,
            "defender_a_proposal": None,
            "defender_b_proposal": None,
            "debate_history": [],
            "judge_decision": None,
            "security_remediation_round": 0,
            "max_security_rounds": 3,
            "final_outcome": "processing",
            "pr_link": None,
            "pr_branch": None,
            "summary_notes": "",
            "agent_execution_log": [],
        }
        background_tasks.add_task(run_agent_workflow_background, initial_func_state)
        logger.info(f"[{functional_id}] Dispatched functional repair pipeline for CI failure.")

    # 2. Determine if security remediation is needed
    if payload.semgrep_json:
        findings = parse_semgrep_json(payload.semgrep_json)
        if findings:
            security_id = f"sec-{uuid.uuid4().hex[:8]}"
            sec_record = Incident(
                id=security_id,
                repo=repo,
                commit_sha=commit_sha,
                branch=branch,
                run_id=run_id,
                raw_logs=f"Security findings: {len(findings)} detected by Semgrep",
                final_outcome="processing",
            )
            db.add(sec_record)
            db.commit()

            active = findings[0]
            findings_dicts = [f.model_dump() for f in findings]

            initial_sec_state: AegisAgentState = {
                "incident_id": security_id,
                "repo": repo,
                "commit_sha": commit_sha,
                "branch": branch,
                "run_id": run_id,
                "raw_logs": "",
                "cleaned_logs": "",
                "is_flaky_ignored": False,
                "flaky_reason": None,
                "diagnosis_category": "security_finding",
                "diagnosis_confidence": 0.9,
                "affected_files": [active.file_path],
                "evidence": active.message,
                "current_patch": None,
                "guardrail_passed": True,
                "guardrail_error": None,
                "rejection_memory_context": "",
                "current_attempt": 0,
                "max_attempts": 3,
                "patch_history": [],
                "test_passed": False,
                "test_output": "",
                "security_findings": findings_dicts,
                "active_finding_id": active.id,
                "attacker_assessment": None,
                "defender_a_proposal": None,
                "defender_b_proposal": None,
                "debate_history": [],
                "judge_decision": None,
                "security_remediation_round": 1,
                "max_security_rounds": 3,
                "final_outcome": "processing",
                "pr_link": None,
                "pr_branch": None,
                "summary_notes": "",
                "agent_execution_log": [],
            }
            background_tasks.add_task(run_security_workflow_background, initial_sec_state)
            logger.info(f"[{security_id}] Dispatched security debate pipeline for {len(findings)} findings.")

    if not functional_id and not security_id:
        return CIResultResponse(
            status="no_action_required",
            message="CI run succeeded with no test failures or security findings.",
            repo=repo,
            commit_sha=commit_sha,
            run_id=run_id,
            duplicate=False,
        )

    dispatches = []
    if functional_id:
        dispatches.append(f"functional repair ({functional_id})")
    if security_id:
        dispatches.append(f"security debate ({security_id})")

    return CIResultResponse(
        status="remediation_triggered",
        message=f"Dispatched {', '.join(dispatches)}.",
        repo=repo,
        commit_sha=commit_sha,
        run_id=run_id,
        functional_incident_id=functional_id,
        security_incident_id=security_id,
        duplicate=False,
    )
