import json
import uuid
from datetime import datetime, timezone
from typing import List, Optional
from sqlalchemy import Column, String, Integer, Float, Text, DateTime, Boolean, UniqueConstraint, ForeignKey, JSON
from backend.database import Base


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(String(64), primary_key=True, index=True)
    repo = Column(String(255), nullable=False)
    commit_sha = Column(String(64), nullable=False)
    branch = Column(String(128), default="main")
    run_id = Column(String(64), nullable=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    
    # Diagnosis fields
    diagnosis_category = Column(String(64), nullable=True)  # dependency_error, test_assertion_failure, flaky_test, lint_error
    diagnosis_confidence = Column(Float, default=0.0)
    affected_files_json = Column(Text, default="[]")
    evidence = Column(Text, nullable=True)
    
    # Execution & review fields
    attempts_made = Column(Integer, default=0)
    final_outcome = Column(String(64), default="pending")  # pr_opened, escalated, ignored_flaky
    pr_link = Column(String(512), nullable=True)
    pr_branch = Column(String(128), nullable=True)
    pr_number = Column(Integer, nullable=True)
    pr_status = Column(String(32), nullable=True)
    
    # Logs and diffs
    raw_logs = Column(Text, nullable=True)
    patch_diff = Column(Text, nullable=True)
    notes = Column(Text, nullable=True)

    # Runtime tracking
    pipeline = Column(String(32), default="functional")
    origin = Column(String(32), default="dashboard_run")
    started_at = Column(DateTime, nullable=True)
    finished_at = Column(DateTime, nullable=True)
    failed_event_writes = Column(Integer, default=0)
    max_attempts = Column(Integer, default=3)

    @property
    def affected_files(self) -> List[str]:
        if not self.affected_files_json:
            return []
        try:
            return json.loads(self.affected_files_json)
        except Exception:
            return []

    @affected_files.setter
    def affected_files(self, files: List[str]):
        self.affected_files_json = json.dumps(files)


class KnownFailure(Base):
    __tablename__ = "known_failures"

    id = Column(Integer, primary_key=True, autoincrement=True)
    signature = Column(String(255), unique=True, index=True)  # e.g., error pattern or hash
    category = Column(String(64), default="flaky_test")
    reason = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class RepoMonitor(Base):
    """Configuration and status of repository push monitoring."""
    __tablename__ = "repo_monitors"
    __table_args__ = (
        UniqueConstraint("repo", "branch", name="uq_repo_branch"),
    )

    id = Column(Integer, primary_key=True, autoincrement=True)
    repo = Column(String(255), nullable=False, index=True)
    branch = Column(String(128), default="main", nullable=False)
    enabled = Column(Boolean, default=True, nullable=False)
    webhook_url = Column(String(512), nullable=True)
    webhook_id = Column(String(64), nullable=True)
    status = Column(String(64), default="inactive")  # active, inactive, failed, token_missing
    status_detail = Column(Text, nullable=True)
    origin = Column(String(32), default="dashboard_run")
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

    @property
    def repository(self) -> str:
        return self.repo

    @repository.setter
    def repository(self, val: str):
        self.repo = val


class ExecutionEvent(Base):
    """
    Persisted execution event record from the LangGraph workflow.
    Provides immutable, chronological timeline data for Live Execution.
    """
    __tablename__ = "execution_events"
    __table_args__ = (
        UniqueConstraint("run_id", "seq", name="uq_run_seq"),
        UniqueConstraint("run_id", "dedupe_key", name="uq_run_dedupe_key"),
    )

    id = Column(String(64), primary_key=True, default=lambda: str(uuid.uuid4()))
    run_id = Column(String(64), ForeignKey("incidents.id"), nullable=False, index=True)
    seq = Column(Integer, nullable=False)
    dedupe_key = Column(String(255), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    event_type = Column(String(64), nullable=False)
    stage = Column(String(64), nullable=False)
    agent = Column(String(64), nullable=True)
    attempt = Column(Integer, nullable=True)
    round = Column(Integer, nullable=True)
    status = Column(String(32), nullable=True)
    title = Column(String(120), nullable=False)
    summary = Column(String(500), nullable=False)
    details = Column(JSON, nullable=True)
    truncated = Column(Boolean, default=False, nullable=False)
    error = Column(Text, nullable=True)


class HumanResolution(Base):
    """
    Audit record for a human engineer manually resolving an escalated incident.
    One resolution per escalated run/incident; never modifies execution_events or runs.
    """
    __tablename__ = "human_resolutions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    run_id = Column(String(64), ForeignKey("incidents.id"), unique=True, nullable=False, index=True)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    note = Column(Text, nullable=False)
    reference_url = Column(Text, nullable=True)
    idempotency_key = Column(String(64), unique=True, nullable=True)




