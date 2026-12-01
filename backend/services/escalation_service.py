import base64
import json
import os
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse, urlunparse

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.models import ExecutionEvent, HumanResolution, Incident
from backend.utils.scrubber import scrub_data, scrub_secrets
from backend.utils.time_utils import to_utc_iso

ESCALATED_OUTCOMES = {"escalated", "security_escalated"}
OPERATIONAL_ORIGINS = ("dashboard_run", "webhook", "external_integration")


class EscalationServiceError(Exception):
    def __init__(self, status_code: int, code: str, message: str, data: Optional[Dict[str, Any]] = None):
        self.status_code = status_code
        self.code = code
        self.message = message
        self.data = data
        super().__init__(message)


def is_incident_escalated(inc: Incident) -> bool:
    return (inc.final_outcome or "").lower() in ESCALATED_OUTCOMES


def _get_pipeline(inc: Incident) -> str:
    if inc.pipeline in ("functional", "security"):
        return inc.pipeline
    if inc.id.startswith("sec-") or inc.diagnosis_category == "security_finding":
        return "security"
    return "functional"


def _encode_cursor(dt: datetime, incident_id: str) -> str:
    payload = {"ts": dt.isoformat(), "id": incident_id}
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(cursor: str) -> Tuple[datetime, str]:
    try:
        padded = cursor + "=" * (-len(cursor) % 4)
        raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict) or "ts" not in payload or "id" not in payload:
            raise ValueError("Invalid cursor structure")
        dt = datetime.fromisoformat(payload["ts"])
        if dt.tzinfo is not None:
            dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
        inc_id = str(payload["id"])
        if not inc_id:
            raise ValueError("Empty cursor id")
        return dt, inc_id
    except Exception:
        raise EscalationServiceError(422, "INVALID_CURSOR", "Invalid pagination cursor.")


def _normalize_dt(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _extract_escalation_metadata(
    inc: Incident,
    events: List[ExecutionEvent],
    resolution: Optional[HumanResolution],
) -> Dict[str, Any]:
    escalated_ev: Optional[ExecutionEvent] = None
    finding_ev: Optional[ExecutionEvent] = None
    attempt_nums = set()

    for ev in events:
        if ev.event_type == "escalated":
            escalated_ev = ev
        if ev.event_type == "finding_parsed" and finding_ev is None:
            finding_ev = ev
        if ev.attempt is not None:
            attempt_nums.add(("attempt", ev.attempt))
        elif ev.round is not None:
            attempt_nums.add(("round", ev.round))

    if escalated_ev and escalated_ev.created_at:
        escalated_at = _normalize_dt(escalated_ev.created_at)
        escalated_at_source = "event"
    else:
        escalated_at = _normalize_dt(inc.finished_at or inc.timestamp)
        escalated_at_source = "run_end"

    esc_details = scrub_data(escalated_ev.details) if (escalated_ev and isinstance(escalated_ev.details, dict)) else {}
    escalation_reason = None
    if isinstance(esc_details.get("reason"), str) and esc_details["reason"].strip():
        escalation_reason = esc_details["reason"].strip()
    elif escalated_ev and escalated_ev.summary:
        escalation_reason = scrub_secrets(escalated_ev.summary)

    severity = None
    if finding_ev and isinstance(finding_ev.details, dict):
        sev = finding_ev.details.get("severity")
        if sev:
            severity = str(sev)

    attempts_used = inc.attempts_made if (inc.attempts_made is not None and inc.attempts_made > 0) else len(attempt_nums)

    return {
        "incident_id": inc.id,
        "run_id": inc.id,
        "repository": inc.repo,
        "branch": inc.branch or None,
        "pipeline": _get_pipeline(inc),
        "category": inc.diagnosis_category or None,
        "severity": severity,
        "escalated_at_dt": escalated_at,
        "escalated_at": escalated_at.isoformat() if escalated_at else None,
        "escalated_at_source": escalated_at_source,
        "escalation_reason": escalation_reason,
        "attempts_used": attempts_used,
        "max_attempts": inc.max_attempts,
        "resolution_status": "resolved" if resolution else "awaiting",
        "original_status": inc.final_outcome,
        "outcome": {
            "label": "Escalated",
            "summary": scrub_secrets(inc.notes) if inc.notes else None,
        },
        "esc_details": esc_details,
    }


def list_escalations(
    db: Session,
    status_filter: str = "all",
    pipeline_filter: str = "all",
    sort_order: str = "newest",
    limit: int = 50,
    cursor: Optional[str] = None,
) -> Dict[str, Any]:
    if status_filter not in ("all", "awaiting", "resolved"):
        raise EscalationServiceError(422, "INVALID_FILTER", "Invalid status filter.")
    if pipeline_filter not in ("all", "functional", "security"):
        raise EscalationServiceError(422, "INVALID_FILTER", "Invalid pipeline filter.")
    if sort_order not in ("newest", "oldest"):
        raise EscalationServiceError(422, "INVALID_SORT", "Invalid sort order.")

    capped_limit = min(max(1, limit), 100)
    cursor_tuple = _decode_cursor(cursor) if cursor else None

    from sqlalchemy import or_
    escalated_runs = (
        db.query(Incident)
        .filter(
            Incident.final_outcome.in_(list(ESCALATED_OUTCOMES)),
            or_(Incident.origin.in_(OPERATIONAL_ORIGINS), Incident.origin.is_(None)),
        )
        .all()
    )

    if not escalated_runs:
        return {
            "items": [],
            "counts": {"all": 0, "awaiting": 0, "resolved": 0},
            "next_cursor": None,
            "has_more": False,
        }

    run_ids = [inc.id for inc in escalated_runs]
    resolutions = db.query(HumanResolution).filter(HumanResolution.run_id.in_(run_ids)).all()
    res_map = {r.run_id: r for r in resolutions}

    # Fetch only escalated & finding_parsed events for list metadata
    meta_events = (
        db.query(ExecutionEvent)
        .filter(
            ExecutionEvent.run_id.in_(run_ids),
            ExecutionEvent.event_type.in_(["escalated", "finding_parsed"]),
        )
        .order_by(ExecutionEvent.seq.asc())
        .all()
    )
    events_by_run: Dict[str, List[ExecutionEvent]] = {rid: [] for rid in run_ids}
    for ev in meta_events:
        events_by_run[ev.run_id].append(ev)

    # Also compute distinct attempt counts only if attempts_made == 0
    zero_attempt_ids = [inc.id for inc in escalated_runs if not inc.attempts_made]
    if zero_attempt_ids:
        attempt_events = (
            db.query(ExecutionEvent.run_id, ExecutionEvent.attempt, ExecutionEvent.round)
            .filter(ExecutionEvent.run_id.in_(zero_attempt_ids))
            .all()
        )
        attempt_sets: Dict[str, set] = {rid: set() for rid in zero_attempt_ids}
        for rid, att, rnd in attempt_events:
            if att is not None:
                attempt_sets[rid].add(("attempt", att))
            elif rnd is not None:
                attempt_sets[rid].add(("round", rnd))
    else:
        attempt_sets = {}

    enriched: List[Dict[str, Any]] = []
    counts = {"all": 0, "awaiting": 0, "resolved": 0}

    for inc in escalated_runs:
        pipeline = _get_pipeline(inc)
        if pipeline_filter != "all" and pipeline != pipeline_filter:
            continue

        res = res_map.get(inc.id)
        item = _extract_escalation_metadata(inc, events_by_run.get(inc.id, []), res)
        if inc.id in attempt_sets and item["attempts_used"] == 0:
            item["attempts_used"] = len(attempt_sets[inc.id])

        counts["all"] += 1
        if item["resolution_status"] == "resolved":
            counts["resolved"] += 1
        else:
            counts["awaiting"] += 1

        if status_filter != "all" and item["resolution_status"] != status_filter:
            continue

        enriched.append(item)

    # Deterministic sort by (escalated_at, incident_id)
    reverse = sort_order == "newest"
    enriched.sort(
        key=lambda x: (x["escalated_at_dt"] or datetime.min, x["incident_id"]),
        reverse=reverse,
    )

    if cursor_tuple:
        c_dt, c_id = cursor_tuple
        if reverse:
            enriched = [
                x for x in enriched
                if ((x["escalated_at_dt"] or datetime.min), x["incident_id"]) < (c_dt, c_id)
            ]
        else:
            enriched = [
                x for x in enriched
                if ((x["escalated_at_dt"] or datetime.min), x["incident_id"]) > (c_dt, c_id)
            ]

    has_more = len(enriched) > capped_limit
    page_items = enriched[:capped_limit]
    next_cursor = None
    if has_more and page_items:
        last = page_items[-1]
        next_cursor = _encode_cursor(last["escalated_at_dt"] or datetime.min, last["incident_id"])

    # Strip internal helper keys
    cleaned_items = []
    for item in page_items:
        item.pop("escalated_at_dt", None)
        item.pop("esc_details", None)
        cleaned_items.append(item)

    return {
        "items": cleaned_items,
        "counts": counts,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }


def get_escalation_detail(db: Session, incident_id: str) -> Optional[Dict[str, Any]]:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc or not is_incident_escalated(inc):
        return None

    events = (
        db.query(ExecutionEvent)
        .filter(ExecutionEvent.run_id == inc.id)
        .order_by(ExecutionEvent.seq.asc())
        .all()
    )
    res = db.query(HumanResolution).filter(HumanResolution.run_id == inc.id).first()
    meta = _extract_escalation_metadata(inc, events, res)
    esc_details = meta.pop("esc_details", {})
    meta.pop("escalated_at_dt", None)

    meta.update({
        "controller_decision": esc_details.get("controller_decision"),
        "termination_condition": esc_details.get("termination_condition"),
        "last_failed_validation": esc_details.get("last_failed_validation"),
        "rejection_rationale": esc_details.get("rejection_rationale"),
        "final_attempt_outcome": esc_details.get("final_attempt_outcome"),
        "pr_url": inc.pr_link,
        "finished_at": inc.finished_at.isoformat() if inc.finished_at else None,
        "resolution": (
            {
                "note": res.note,
                "reference_url": res.reference_url,
                "created_at": res.created_at.isoformat() if res.created_at else None,
            }
            if res
            else None
        ),
    })
    return meta


def get_escalation_attempts(db: Session, incident_id: str) -> Optional[Dict[str, Any]]:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc or not is_incident_escalated(inc):
        return None

    events = (
        db.query(ExecutionEvent)
        .filter(ExecutionEvent.run_id == inc.id)
        .order_by(ExecutionEvent.seq.asc())
        .all()
    )

    # Group events by (label_kind, number) in controller appearance order
    groups: List[Tuple[str, int]] = []
    group_events: Dict[Tuple[str, int], List[ExecutionEvent]] = {}
    retry_triggers: Dict[int, ExecutionEvent] = {}
    stop_reason: Optional[str] = None

    pipeline = _get_pipeline(inc)
    for ev in events:
        if ev.event_type == "escalated" and isinstance(ev.details, dict):
            tc = ev.details.get("termination_condition")
            if tc:
                stop_reason = str(tc)

        if ev.event_type in ("retry_started", "next_round_started"):
            num = ev.attempt if ev.attempt is not None else ev.round
            if num is not None:
                retry_triggers[num] = ev

        if ev.round is not None:
            key = ("round", ev.round)
        elif ev.attempt is not None:
            key = ("round" if pipeline == "security" else "attempt", ev.attempt)
        else:
            continue

        if key not in group_events:
            groups.append(key)
            group_events[key] = []
        group_events[key].append(ev)

    attempts_out: List[Dict[str, Any]] = []
    for idx, key in enumerate(groups):
        label_kind, number = key
        evs = group_events[key]

        # Derive status strictly from persisted records (section 8)
        is_validated: Optional[bool] = None
        has_rejected = False
        has_failed = False
        has_terminal_attempt_ev = False

        candidate: Optional[str] = None
        outcome_label: Optional[str] = None
        outcome_summary: Optional[str] = None
        feedback: Optional[str] = None

        for ev in evs:
            details = ev.details if isinstance(ev.details, dict) else {}
            if "validated" in details and details["validated"] is True:
                is_validated = True
            elif "validated" in details and details["validated"] is False and is_validated is None:
                is_validated = False

            if ev.status == "rejected":
                has_rejected = True
            if (
                ev.event_type in ("patch_apply_failed", "pr_failed")
                or ev.status == "failed"
                or ev.error is not None
                or (ev.event_type in ("sandbox_tests", "sandbox_tests_completed") and (details.get("tests_failed") or 0) > 0)
            ):
                has_failed = True

            if ev.event_type in ("reviewer_decision", "judge_decision", "pr_created", "escalated", "final_outcome"):
                has_terminal_attempt_ev = True
                outcome_label = ev.status or ev.event_type
                outcome_summary = ev.summary

            if ev.event_type == "candidate_selected" and details.get("candidate"):
                candidate = str(details["candidate"])
            elif ev.event_type in ("fix_proposed", "defender_proposal") and not candidate and ev.agent:
                candidate = ev.agent

            fb = details.get("feedback_for_next_attempt") or details.get("judge_feedback")
            if fb:
                feedback = scrub_secrets(fb if isinstance(fb, str) else json.dumps(fb))

        has_next_retry = (number + 1) in retry_triggers or (idx + 1 < len(groups))

        if is_validated is True:
            derived_status = "VALIDATED"
        elif has_rejected:
            derived_status = "REJECTED"
        elif has_failed:
            derived_status = "FAILED"
        elif has_next_retry:
            derived_status = "RETRY"
        elif evs and not has_terminal_attempt_ev:
            derived_status = "INCOMPLETE"
        else:
            derived_status = None

        retry_ev = retry_triggers.get(number)
        retry_reason = scrub_secrets(retry_ev.summary) if retry_ev else None

        if not outcome_summary and evs:
            outcome_summary = evs[-1].summary

        attempts_out.append({
            "label_kind": label_kind,
            "number": number,
            "candidate": candidate,
            "status": derived_status,
            "validated": is_validated,
            "outcome": {
                "label": outcome_label,
                "summary": scrub_secrets(outcome_summary) if outcome_summary else None,
            },
            "timestamp": evs[-1].created_at.isoformat() if evs[-1].created_at else None,
            "event_seqs": [e.seq for e in evs],
            "retry_reason": retry_reason,
            "feedback": feedback,
        })

    final_candidate = None
    if attempts_out:
        last_att = attempts_out[-1]
        final_candidate = {
            "status": last_att["status"],
            "label_kind": last_att["label_kind"],
            "number": last_att["number"],
        }

    return {
        "attempts": attempts_out,
        "final_candidate": final_candidate,
        "stop_reason": stop_reason,
    }


def validate_and_create_resolution(
    db: Session,
    incident_id: str,
    note_raw: Any,
    reference_url_raw: Any,
    idempotency_key: Optional[str],
) -> Tuple[int, Dict[str, Any]]:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc or not is_incident_escalated(inc):
        raise EscalationServiceError(404, "NOT_FOUND", "Incident not found or not escalated.")

    # Validate Idempotency-Key header (must be a UUID)
    if not idempotency_key or not isinstance(idempotency_key, str):
        raise EscalationServiceError(422, "INVALID_IDEMPOTENCY_KEY", "Idempotency-Key header must be a valid UUID.")
    try:
        normalized_key = str(uuid.UUID(idempotency_key.strip()))
    except Exception:
        raise EscalationServiceError(422, "INVALID_IDEMPOTENCY_KEY", "Idempotency-Key header must be a valid UUID.")

    # Validate note
    if not isinstance(note_raw, str):
        raise EscalationServiceError(422, "INVALID_NOTE", "Resolution note is required.")
    if "\x00" in note_raw:
        raise EscalationServiceError(422, "INVALID_NOTE", "Resolution note contains invalid characters.")

    trimmed_note = note_raw.strip()
    if not trimmed_note:
        raise EscalationServiceError(422, "INVALID_NOTE", "Resolution note cannot be empty.")
    if len(trimmed_note) > 2000:
        raise EscalationServiceError(422, "INVALID_NOTE", "Resolution note cannot exceed 2,000 characters.")

    # Redaction check: reject if scrub_secrets alters the note
    if scrub_secrets(trimmed_note) != trimmed_note:
        raise EscalationServiceError(422, "SECRET_DETECTED", "Remove the secret-like text and try again.")

    # Validate optional reference_url
    clean_ref_url: Optional[str] = None
    if reference_url_raw is not None and str(reference_url_raw).strip() != "":
        ref_str = str(reference_url_raw).strip()
        if len(ref_str) > 2048 or "\x00" in ref_str:
            raise EscalationServiceError(422, "INVALID_REFERENCE_URL", "Invalid reference URL.")

        parsed = urlparse(ref_str)
        expected_host = os.getenv("GITHUB_HOST", "github.com").lower().strip()
        if parsed.scheme.lower() != "https":
            raise EscalationServiceError(422, "INVALID_REFERENCE_URL", "Reference URL must use https.")
        if parsed.username is not None or parsed.password is not None:
            raise EscalationServiceError(422, "INVALID_REFERENCE_URL", "Reference URL must not contain credentials.")
        if not parsed.hostname or parsed.hostname.lower() != expected_host:
            raise EscalationServiceError(
                422,
                "INVALID_REFERENCE_URL",
                f"Reference URL host must be {expected_host}.",
            )

        # Path must start with /{owner}/{repo}/ (case-insensitive) and next segment must be pull|commit|issues
        path_parts = [p for p in parsed.path.split("/") if p]
        repo_parts = [p for p in (inc.repo or "").split("/") if p]
        if (
            len(repo_parts) != 2
            or len(path_parts) < 4
            or path_parts[0].lower() != repo_parts[0].lower()
            or path_parts[1].lower() != repo_parts[1].lower()
            or path_parts[2].lower() not in ("pull", "commit", "issues")
        ):
            raise EscalationServiceError(
                422,
                "INVALID_REFERENCE_URL",
                f"Reference URL must point to a pull, commit, or issue in {inc.repo}.",
            )

        # Remove fragment before storage
        clean_ref_url = urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, parsed.query, ""))

    def _serialize(res: HumanResolution) -> Dict[str, Any]:
        return {
            "incident_id": res.run_id,
            "note": res.note,
            "reference_url": res.reference_url,
            "created_at": res.created_at.isoformat() if res.created_at else None,
        }

    # Check idempotency key replay first
    existing_by_key = (
        db.query(HumanResolution)
        .filter(HumanResolution.idempotency_key == normalized_key)
        .first()
    )
    if existing_by_key:
        if (
            existing_by_key.run_id == inc.id
            and existing_by_key.note == trimmed_note
            and existing_by_key.reference_url == clean_ref_url
        ):
            return 200, _serialize(existing_by_key)
        raise EscalationServiceError(
            422,
            "IDEMPOTENCY_CONFLICT",
            "Idempotency-Key was already used with a different request body.",
        )

    # Check if already resolved
    existing_by_run = (
        db.query(HumanResolution)
        .filter(HumanResolution.run_id == inc.id)
        .first()
    )
    if existing_by_run:
        raise EscalationServiceError(
            409,
            "ALREADY_RESOLVED",
            "This incident was already resolved.",
            data={"resolution": _serialize(existing_by_run)},
        )

    new_res = HumanResolution(
        run_id=inc.id,
        note=trimmed_note,
        reference_url=clean_ref_url,
        idempotency_key=normalized_key,
    )
    try:
        db.add(new_res)
        db.commit()
        db.refresh(new_res)
        return 201, _serialize(new_res)
    except IntegrityError:
        db.rollback()
        existing_key = (
            db.query(HumanResolution)
            .filter(HumanResolution.idempotency_key == normalized_key)
            .first()
        )
        if existing_key:
            if (
                existing_key.run_id == inc.id
                and existing_key.note == trimmed_note
                and existing_key.reference_url == clean_ref_url
            ):
                return 200, _serialize(existing_key)
            raise EscalationServiceError(
                422,
                "IDEMPOTENCY_CONFLICT",
                "Idempotency-Key was already used with a different request body.",
            )

        existing_run = (
            db.query(HumanResolution)
            .filter(HumanResolution.run_id == inc.id)
            .first()
        )
        if existing_run:
            raise EscalationServiceError(
                409,
                "ALREADY_RESOLVED",
                "This incident was already resolved.",
                data={"resolution": _serialize(existing_run)},
            )
        raise

