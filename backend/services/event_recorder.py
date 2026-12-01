import logging
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from sqlalchemy import func
from sqlalchemy.exc import IntegrityError

from backend.database import SessionLocal
from backend.models import ExecutionEvent, Incident
from backend.utils.scrubber import scrub_secrets, scrub_data

logger = logging.getLogger("aegis.events")

# Content caps in characters / bytes
SUMMARY_CAP = 500
LOG_EXCERPT_CAP = 8 * 1024       # 8 KB
TEST_OUTPUT_CAP = 16 * 1024      # 16 KB
PATCH_CAP = 200 * 1024           # 200 KB


def record_execution_event(
    run_id: str,
    event_type: str,
    stage: str,
    title: str,
    summary: str,
    agent: Optional[str] = None,
    attempt: Optional[int] = None,
    round_num: Optional[int] = None,
    status: Optional[str] = None,
    details: Optional[Dict[str, Any]] = None,
    error: Optional[str] = None,
    discriminator: Optional[str] = None,
) -> Optional[ExecutionEvent]:
    """
    Persists an execution event record for a run with strict idempotency,
    content capping, and credential redaction.
    Uses its own isolated database session per call.
    """
    if not run_id:
        logger.error("Cannot record execution event without run_id")
        return None

    # Dedupe key constructed from event coordinates
    dedupe_key = (
        f"{event_type}:{stage}:{attempt if attempt is not None else 0}:"
        f"{round_num if round_num is not None else 0}:{discriminator or ''}"
    )

    truncated = False

    # Title cap and scrubbing
    scrubbed_title = scrub_secrets(title or "").strip()
    if len(scrubbed_title) > 120:
        scrubbed_title = scrubbed_title[:117] + "..."
        truncated = True

    # Summary cap and scrubbing
    scrubbed_summary = scrub_secrets(summary or "").strip()
    if len(scrubbed_summary) > SUMMARY_CAP:
        scrubbed_summary = scrubbed_summary[:SUMMARY_CAP - 3] + "..."
        truncated = True

    # Error scrubbing
    scrubbed_error = scrub_secrets(error) if error else None

    # Details processing and capping
    scrubbed_details: Dict[str, Any] = {}
    if details:
        scrubbed_details = scrub_data(details)
        # Check and cap large payload fields
        for log_key in ("log_excerpt", "raw_logs", "cleaned_logs"):
            if log_key in scrubbed_details and isinstance(scrubbed_details[log_key], str):
                if len(scrubbed_details[log_key]) > LOG_EXCERPT_CAP:
                    scrubbed_details[log_key] = scrubbed_details[log_key][:LOG_EXCERPT_CAP]
                    truncated = True

        for test_key in ("test_output", "output", "test_tail"):
            if test_key in scrubbed_details and isinstance(scrubbed_details[test_key], str):
                if len(scrubbed_details[test_key]) > TEST_OUTPUT_CAP:
                    # Keep the tail for test outputs
                    scrubbed_details[test_key] = scrubbed_details[test_key][-TEST_OUTPUT_CAP:]
                    truncated = True

        for patch_key in ("patch", "diff", "patch_diff", "proposal_diff"):
            if patch_key in scrubbed_details and isinstance(scrubbed_details[patch_key], str):
                if len(scrubbed_details[patch_key]) > PATCH_CAP:
                    scrubbed_details[patch_key] = scrubbed_details[patch_key][:PATCH_CAP]
                    truncated = True

    db = SessionLocal()
    max_retries = 5
    try:
        for retry_idx in range(max_retries):
            try:
                # 1. Dedupe check: insert-if-absent
                existing = (
                    db.query(ExecutionEvent)
                    .filter(
                        ExecutionEvent.run_id == run_id,
                        ExecutionEvent.dedupe_key == dedupe_key,
                    )
                    .first()
                )
                if existing:
                    return existing

                # 2. Assign atomic seq inside transaction
                max_seq = (
                    db.query(func.max(ExecutionEvent.seq))
                    .filter(ExecutionEvent.run_id == run_id)
                    .scalar()
                    or 0
                )
                seq = max_seq + 1

                event_id = f"evt-{uuid.uuid4().hex[:12]}"
                event = ExecutionEvent(
                    id=event_id,
                    run_id=run_id,
                    seq=seq,
                    dedupe_key=dedupe_key,
                    created_at=datetime.now(timezone.utc),
                    event_type=event_type,
                    stage=stage,
                    agent=agent,
                    attempt=attempt,
                    round=round_num,
                    status=status,
                    title=scrubbed_title,
                    summary=scrubbed_summary,
                    details=scrubbed_details if scrubbed_details else None,
                    truncated=truncated,
                    error=scrubbed_error,
                )
                db.add(event)

                # Update parent Incident timestamp & state where appropriate
                inc = db.query(Incident).filter(Incident.id == run_id).first()
                if inc:
                    if inc.started_at is None:
                        inc.started_at = datetime.now(timezone.utc)
                    # Terminal events update incident finished_at and final_outcome
                    if event_type in ("final_outcome", "pr_created", "escalated"):
                        inc.finished_at = datetime.now(timezone.utc)
                        if (
                            event_type == "final_outcome"
                            and isinstance(details, dict)
                            and isinstance(details.get("outcome"), str)
                            and details["outcome"].strip()
                        ):
                            inc.final_outcome = details["outcome"].strip()
                        else:
                            inc.final_outcome = status or ("escalated" if event_type == "escalated" else "completed")

                db.commit()
                db.refresh(event)
                logger.info(f"[{run_id}] Event #{seq} recorded: {event_type} ({stage}) [{status or 'ok'}]")
                return event

            except IntegrityError as ie:
                db.rollback()
                # Check if conflict was due to dedupe_key (another thread wrote it)
                existing = (
                    db.query(ExecutionEvent)
                    .filter(
                        ExecutionEvent.run_id == run_id,
                        ExecutionEvent.dedupe_key == dedupe_key,
                    )
                    .first()
                )
                if existing:
                    return existing

                # If conflict was on seq, back off and retry
                time.sleep(0.02 * (retry_idx + 1))
            except Exception:
                db.rollback()
                raise

        logger.error(f"[{run_id}] Max retries exceeded assigning seq for event {event_type}")
        return None

    except Exception as e:
        logger.error(f"[{run_id}] Unhandled failure recording execution event {event_type}: {e}", exc_info=True)
        # Record failed write count on run
        try:
            db_err = SessionLocal()
            inc = db_err.query(Incident).filter(Incident.id == run_id).first()
            if inc:
                inc.failed_event_writes = (inc.failed_event_writes or 0) + 1
                db_err.commit()
            db_err.close()
        except Exception:
            pass
        return None
    finally:
        db.close()


def parse_test_counts(test_output: Optional[str]) -> Dict[str, Optional[int]]:
    """
    Extracts pytest test count metrics from raw sandbox test output without inventing defaults.
    Missing counts remain None (not zero).
    """
    import re
    if not test_output or not isinstance(test_output, str):
        return {}

    counts: Dict[str, Optional[int]] = {}
    m_passed = re.search(r"(\d+)\s+passed", test_output)
    m_failed = re.search(r"(\d+)\s+failed", test_output)
    m_skipped = re.search(r"(\d+)\s+skipped", test_output)
    m_error = re.search(r"(\d+)\s+error", test_output)
    m_collected = re.search(r"collected\s+(\d+)\s+item", test_output)

    if m_passed:
        counts["tests_passed"] = int(m_passed.group(1))
    if m_failed or m_error:
        counts["tests_failed"] = (int(m_failed.group(1)) if m_failed else 0) + (int(m_error.group(1)) if m_error else 0)
    if m_skipped:
        counts["tests_skipped"] = int(m_skipped.group(1))

    if m_collected:
        counts["tests_run"] = int(m_collected.group(1))
    elif any(k in counts for k in ("tests_passed", "tests_failed", "tests_skipped")):
        counts["tests_run"] = (
            (counts.get("tests_passed") or 0)
            + (counts.get("tests_failed") or 0)
            + (counts.get("tests_skipped") or 0)
        )

    return counts
