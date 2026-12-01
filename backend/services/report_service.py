import glob
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy.orm import Session

from backend.models import ExecutionEvent, HumanResolution, Incident
from backend.utils.scrubber import scrub_data, scrub_secrets
from backend.utils.time_utils import to_utc_iso
from experiments.phase4_v2.calculate_v2_metrics import compute_v2_metrics
from experiments.phase4_v2.evaluation_schema_v2 import ScenarioRecord, V2Outcome

OPERATIONAL_ORIGINS = ("dashboard_run", "webhook", "external_integration")

WORKSPACE_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
V2_RUNS_GLOB = os.path.join(WORKSPACE_ROOT, "experiments", "phase4_v2", "records_v2_runs", "*", "phase4_v2_benchmark_summary.json")
V2_DEFAULT_SUMMARY = os.path.join(WORKSPACE_ROOT, "experiments", "phase4_v2", "records_v2", "phase4_v2_benchmark_summary.json")


class ReportServiceError(Exception):
    def __init__(self, status_code: int, code: str, message: str):
        self.status_code = status_code
        self.code = code
        self.message = message
        super().__init__(message)


def validate_evaluation_id(evaluation_id: str) -> str:
    if not evaluation_id or not isinstance(evaluation_id, str):
        raise ReportServiceError(422, "INVALID_EVALUATION_ID", "This evaluation ID is not valid.")
    trimmed = evaluation_id.strip()
    if not re.match(r"^[a-zA-Z0-9_\-:]+$", trimmed) or len(trimmed) > 96 or len(trimmed) < 3:
        raise ReportServiceError(422, "INVALID_EVALUATION_ID", "This evaluation ID is not valid.")
    return trimmed


def _discover_benchmark_summaries() -> Dict[str, Dict[str, Any]]:
    """Discover persisted Phase 4 v2 benchmark summaries without modifying them."""
    found: Dict[str, Dict[str, Any]] = {}
    paths = sorted(glob.glob(V2_RUNS_GLOB))
    if os.path.exists(V2_DEFAULT_SUMMARY):
        paths.append(V2_DEFAULT_SUMMARY)

    for p in paths:
        try:
            with open(p, "r", encoding="utf-8") as f:
                raw = json.load(f)
            bid = raw.get("benchmark_id")
            if bid and bid not in found:
                found[bid] = {"path": p, "data": raw}
        except Exception:
            continue
    return found


def list_available_evaluations(db: Session) -> List[Dict[str, Any]]:
    evaluations: List[Dict[str, Any]] = []
    benchmarks = _discover_benchmark_summaries()
    for bid, info in benchmarks.items():
        data = info["data"]
        evaluations.append({
            "evaluation_id": bid,
            "label": f"Benchmark Evaluation ({bid})",
            "scope_kind": "benchmark_run",
            "model_identifier": data.get("model_identifier"),
            "timestamp": data.get("timestamp"),
            "total_scenarios": data.get("total_scenarios", len(data.get("scenario_records", []))),
            "eligible_scenarios": data.get("eligible_scenarios", 0),
        })

    # Operational runs aggregate from SQLite (excluding test fixtures, seeds, and benchmarks)
    from sqlalchemy import or_
    op_filter = or_(Incident.origin.in_(OPERATIONAL_ORIGINS), Incident.origin.is_(None))
    inc_count = db.query(Incident).filter(op_filter).count()
    if inc_count > 0:
        evaluations.append({
            "evaluation_id": "operational_runs",
            "label": "Operational Dashboard Runs (Aggregate)",
            "scope_kind": "operational_aggregate",
            "model_identifier": None,
            "timestamp": None,
            "total_scenarios": inc_count,
            "eligible_scenarios": None,
        })

    return evaluations


def _pct_str(num: int, den: int) -> Tuple[Optional[float], str]:
    if den <= 0:
        return None, "—"
    pct = round((num / den) * 100.0, 1)
    return pct, f"{num} of {den} ({pct:.1f}%)"


def _classify_benchmark_scenario(s: ScenarioRecord) -> Dict[str, Any]:
    outcome = s.final_outcome
    if outcome in (V2Outcome.PRECONDITION_FAILED, V2Outcome.SKIPPED, V2Outcome.ERROR):
        eligibility = "excluded"
        exclusion_reason = s.precondition_error or f"Excluded due to outcome: {outcome.value}"
    else:
        eligibility = "eligible"
        exclusion_reason = None

    is_escalated = outcome in (V2Outcome.ESCALATED, V2Outcome.SECURITY_ESCALATED)
    if s.timed_out:
        classification = "timed_out"
        outcome_label = "Timed out"
    elif outcome in (V2Outcome.REMEDIATED_LOCALLY, V2Outcome.SECURITY_REMEDIATED_LOCALLY):
        classification = "autonomous_success"
        outcome_label = "Autonomous remediation successful"
    elif is_escalated:
        classification = "escalated"
        outcome_label = "Escalated"
    elif outcome in (V2Outcome.PRECONDITION_FAILED, V2Outcome.SKIPPED, V2Outcome.ERROR):
        classification = "excluded"
        outcome_label = "Excluded from evaluation"
    else:
        classification = "incomplete"
        outcome_label = "Incomplete"

    # Validation outcome strictly from deterministic evidence on winning/last attempt
    last_att = s.attempt_history[-1] if s.attempt_history else None
    if outcome in (V2Outcome.REMEDIATED_LOCALLY, V2Outcome.SECURITY_REMEDIATED_LOCALLY):
        validation_outcome = "Validated"
    elif last_att and last_att.test_status == "NOT_RUN" and not last_att.patch_applied:
        validation_outcome = "Not run"
    elif last_att:
        validation_outcome = "Not validated"
    else:
        validation_outcome = "Not run"

    esc_reason = None
    if is_escalated:
        if last_att and last_att.failure_reason:
            esc_reason = last_att.failure_reason
        elif s.summary_notes:
            esc_reason = s.summary_notes

    return {
        "id": s.scenario_id,
        "run_id": None,
        "name": s.scenario_label or s.scenario_name,
        "suite": s.suite.value,
        "category": s.cwe_or_category,
        "severity": None,
        "attempts_executed": s.attempts_executed,
        "successful_attempt": s.successful_attempt,
        "outcome_classification": classification,
        "outcome_label": outcome_label,
        "validation_outcome": validation_outcome,
        "escalation_status": "escalated" if is_escalated else "not_escalated",
        "human_resolution_status": None,
        "escalation_reason": esc_reason,
        "eligibility": eligibility,
        "exclusion_reason": exclusion_reason,
        "repository": "AegisCI Benchmark Fixtures",
        "branch": None,
        "timestamp": s.timestamp_completed or s.timestamp_started,
        "summary": scrub_secrets(s.summary_notes or f"Outcome: {outcome.value}"),
        "regression_detected": any(a.regression_detected is True for a in s.attempt_history),
        "regression_checked": any(a.regression_detected is not None for a in s.attempt_history),
        "benchmark_attempts": [scrub_data(a.model_dump(mode="json")) for a in s.attempt_history],
        "event_seqs": [],
    }


def _build_benchmark_report(evaluation_id: str, raw_summary: Dict[str, Any]) -> Dict[str, Any]:
    raw_records = raw_summary.get("scenario_records", [])
    records = [ScenarioRecord.model_validate(r) for r in raw_records]
    summary = compute_v2_metrics(records, benchmark_id=evaluation_id)

    incidents = [_classify_benchmark_scenario(s) for s in records]
    eligible_recs = [s for s, inc in zip(records, incidents) if inc["eligibility"] == "eligible"]
    excluded_recs = [inc for inc in incidents if inc["eligibility"] == "excluded"]
    exclusion_reasons = sorted({inc["exclusion_reason"] for inc in excluded_recs if inc["exclusion_reason"]})

    elig_n = summary.eligible_scenarios
    total_n = summary.total_scenarios
    succ_n = summary.attempt_1_successes + summary.attempt_2_successes + summary.attempt_3_successes
    entered_retry = elig_n - summary.attempt_1_successes
    retry_rec_n = summary.attempt_2_successes + summary.attempt_3_successes

    # Patch success rate: validated successful patches / eligible scenarios
    patch_succ_n = sum(
        1 for s in eligible_recs
        if s.final_outcome in (V2Outcome.REMEDIATED_LOCALLY, V2Outcome.SECURITY_REMEDIATED_LOCALLY)
    )

    # Regression rate across scenarios with explicit regression_detected != None
    reg_checked = [inc for inc in incidents if inc["eligibility"] == "eligible" and inc["regression_checked"]]
    reg_true = [inc for inc in reg_checked if inc["regression_detected"]]

    # Average attempts to convergence (only converged scenarios)
    converged = [s for s in eligible_recs if s.successful_attempt is not None]

    metrics: List[Dict[str, Any]] = []
    not_reported: List[Dict[str, str]] = []

    if elig_n > 0:
        _, y_disp = _pct_str(succ_n, elig_n)
        metrics.append({
            "key": "autonomous_remediation_yield",
            "label": "AUTONOMOUS REMEDIATION YIELD",
            "value_display": f"{summary.eligible_scenario_rate * 100:.1f}%",
            "sample_display": y_disp,
            "numerator": succ_n,
            "denominator": elig_n,
            "percentage": round(summary.eligible_scenario_rate * 100, 1),
            "sample_size": elig_n,
            "definition": "Proportion of eligible scenarios successfully remediated autonomously with deterministic validation passing.",
            "calculation": "total_successful / eligible_scenarios",
            "eligible_records": elig_n,
            "excluded_records": len(excluded_recs),
            "exclusion_reasons": exclusion_reasons,
            "evaluation_id": evaluation_id,
        })

        _, f_disp = _pct_str(summary.attempt_1_successes, elig_n)
        metrics.append({
            "key": "first_attempt_success_rate",
            "label": "FIRST-ATTEMPT SUCCESS RATE",
            "value_display": f"{summary.attempt_1_success_rate * 100:.1f}%",
            "sample_display": f_disp,
            "numerator": summary.attempt_1_successes,
            "denominator": elig_n,
            "percentage": round(summary.attempt_1_success_rate * 100, 1),
            "sample_size": elig_n,
            "definition": "Proportion of eligible scenarios resolved autonomously on the first attempt.",
            "calculation": "attempt_1_successes / eligible_scenarios",
            "eligible_records": elig_n,
            "excluded_records": len(excluded_recs),
            "exclusion_reasons": exclusion_reasons,
            "evaluation_id": evaluation_id,
        })

        if entered_retry > 0:
            _, r_disp = _pct_str(retry_rec_n, entered_retry)
            metrics.append({
                "key": "retry_recovery_rate",
                "label": "RETRY RECOVERY RATE",
                "value_display": f"{summary.adaptive_recovery_rate * 100:.1f}%",
                "sample_display": r_disp,
                "numerator": retry_rec_n,
                "denominator": entered_retry,
                "percentage": round(summary.adaptive_recovery_rate * 100, 1),
                "sample_size": entered_retry,
                "definition": "Proportion of eligible scenarios failing attempt 1 that recovered on attempt 2 or 3.",
                "calculation": "(attempt_2_successes + attempt_3_successes) / (eligible_scenarios - attempt_1_successes)",
                "eligible_records": entered_retry,
                "excluded_records": summary.attempt_1_successes + len(excluded_recs),
                "exclusion_reasons": ["Resolved on attempt 1 (did not enter retry)"] + exclusion_reasons,
                "evaluation_id": evaluation_id,
            })
        else:
            not_reported.append({"label": "RETRY RECOVERY RATE", "reason": "No eligible scenarios failed attempt 1 and entered retry."})

        p_pct, p_disp = _pct_str(patch_succ_n, elig_n)
        metrics.append({
            "key": "patch_success_rate",
            "label": "PATCH SUCCESS RATE",
            "value_display": f"{p_pct:.1f}%" if p_pct is not None else "—",
            "sample_display": p_disp,
            "numerator": patch_succ_n,
            "denominator": elig_n,
            "percentage": p_pct,
            "sample_size": elig_n,
            "definition": "Proportion of eligible scenarios whose candidate patch applied and passed all deterministic validation checks.",
            "calculation": "validated_patch_scenarios / eligible_scenarios",
            "eligible_records": elig_n,
            "excluded_records": len(excluded_recs),
            "exclusion_reasons": exclusion_reasons,
            "evaluation_id": evaluation_id,
        })

        if len(reg_checked) > 0:
            reg_pct, reg_disp = _pct_str(len(reg_true), len(reg_checked))
            metrics.append({
                "key": "regression_rate",
                "label": "REGRESSION RATE",
                "value_display": f"{reg_pct:.1f}%",
                "sample_display": reg_disp,
                "numerator": len(reg_true),
                "denominator": len(reg_checked),
                "percentage": reg_pct,
                "sample_size": len(reg_checked),
                "definition": "Proportion of regression-checked eligible scenarios with a confirmed regression.",
                "calculation": "scenarios_with_regression_detected / scenarios_with_regression_check",
                "eligible_records": len(reg_checked),
                "excluded_records": total_n - len(reg_checked),
                "exclusion_reasons": exclusion_reasons,
                "evaluation_id": evaluation_id,
            })
        else:
            not_reported.append({"label": "REGRESSION RATE", "reason": "No scenarios recorded deterministic regression check results."})

        esc_pct, esc_disp = _pct_str(summary.escalated_count, elig_n)
        metrics.append({
            "key": "escalation_rate",
            "label": "ESCALATION RATE",
            "value_display": f"{esc_pct:.1f}%",
            "sample_display": esc_disp,
            "numerator": summary.escalated_count,
            "denominator": elig_n,
            "percentage": esc_pct,
            "sample_size": elig_n,
            "definition": "Proportion of eligible scenarios that exhausted retry limits and escalated for human review.",
            "calculation": "escalated_count / eligible_scenarios",
            "eligible_records": elig_n,
            "excluded_records": len(excluded_recs),
            "exclusion_reasons": exclusion_reasons,
            "evaluation_id": evaluation_id,
        })

        if converged:
            avg_conv = round(sum(s.successful_attempt for s in converged if s.successful_attempt) / len(converged), 2)
            metrics.append({
                "key": "avg_attempts_to_convergence",
                "label": "AVG CONVERGENCE ATTEMPTS",
                "value_display": f"{avg_conv:.2f}",
                "sample_display": f"n = {len(converged)} converged",
                "numerator": sum(s.successful_attempt for s in converged if s.successful_attempt),
                "denominator": len(converged),
                "percentage": None,
                "sample_size": len(converged),
                "definition": "Mean autonomous attempts required across scenarios that converged without escalation.",
                "calculation": "sum(successful_attempt) / converged_scenarios",
                "eligible_records": len(converged),
                "excluded_records": total_n - len(converged),
                "exclusion_reasons": ["Escalated or non-converged scenarios excluded from convergence mean"],
                "evaluation_id": evaluation_id,
            })
        else:
            not_reported.append({"label": "AVG CONVERGENCE ATTEMPTS", "reason": "No scenarios converged autonomously."})
    else:
        not_reported.append({"label": "ALL METRICS", "reason": "No eligible scenarios in this evaluation."})

    # Functional & security breakdown (strictly separate denominators)
    def _suite_breakdown(suite_name: str) -> Dict[str, Any]:
        suite_all = [s for s in records if s.suite.value == suite_name]
        suite_elig = [s for s in eligible_recs if s.suite.value == suite_name]
        s_n = len(suite_elig)
        s_succ = sum(1 for s in suite_elig if s.successful_attempt is not None)
        s_att1 = sum(1 for s in suite_elig if s.successful_attempt == 1)
        s_retry_den = s_n - s_att1
        s_retry_num = sum(1 for s in suite_elig if s.successful_attempt in (2, 3))
        s_esc = sum(1 for s in suite_elig if s.final_outcome in (V2Outcome.ESCALATED, V2Outcome.SECURITY_ESCALATED))
        s_val_fail = sum(
            1 for s in suite_elig
            if s.final_outcome not in (V2Outcome.REMEDIATED_LOCALLY, V2Outcome.SECURITY_REMEDIATED_LOCALLY)
        )
        _, succ_d = _pct_str(s_succ, s_n)
        _, att1_d = _pct_str(s_att1, s_n)
        _, ret_d = _pct_str(s_retry_num, s_retry_den)
        _, esc_d = _pct_str(s_esc, s_n)

        out: Dict[str, Any] = {
            "scenarios": len(suite_all),
            "eligible": s_n,
            "autonomous_success": s_succ,
            "autonomous_success_display": succ_d,
            "first_attempt": s_att1,
            "first_attempt_display": att1_d,
            "retry_recovery": s_retry_num,
            "retry_recovery_denominator": s_retry_den,
            "retry_recovery_display": ret_d,
            "escalated": s_esc,
            "escalated_display": esc_d,
            "validation_failures": s_val_fail,
        }
        if suite_name == "security":
            out["validation_evidence_categories"] = [
                "Sandbox unit & regression tests",
                "Targeted Semgrep security validation",
                "Attacker exploit retest",
                "Cleanup & fixture integrity verification",
            ]
        return out

    # Escalation analysis
    esc_incidents = [inc for inc in incidents if inc["escalation_status"] == "escalated"]
    attempts_before_esc: Dict[str, int] = {}
    reasons_map: Dict[str, int] = {}
    for inc in esc_incidents:
        k = f"Attempt {inc['attempts_executed']}"
        attempts_before_esc[k] = attempts_before_esc.get(k, 0) + 1
        r_text = inc.get("escalation_reason") or "No escalation reason was recorded."
        reasons_map[r_text] = reasons_map.get(r_text, 0) + 1

    _, esc_rate_disp = _pct_str(len(esc_incidents), elig_n)
    _, retry_rec_disp = _pct_str(retry_rec_n, entered_retry)

    return {
        "evaluation_id": evaluation_id,
        "scope_label": f"Benchmark Evaluation ({evaluation_id})",
        "scope_kind": "benchmark_run",
        "model_identifier": summary.model_identifier,
        "model_provider": summary.model_provider,
        "timestamp": summary.timestamp,
        "total_scenarios": total_n,
        "eligible_scenarios": elig_n,
        "excluded_scenarios": len(excluded_recs),
        "metrics": metrics,
        "not_reported_metrics": not_reported,
        "methodology": {
            "eligibility_rules": "Scenarios with valid preconditions that were not skipped or aborted by unhandled errors (PRECONDITION_FAILED, SKIPPED, ERROR excluded).",
            "success_definition": "Deterministic validation passed (baseline passed, failure reproduced, patch applied, tests passed with positive collection, zero regressions, cleanup/fixture integrity verified; security adds Semgrep clear and attacker retest pass).",
            "validation_criteria": "Isolated sandbox execution; LLM Judge approval alone never satisfies validation.",
            "retry_limits": "Maximum 3 adaptive attempts per scenario.",
        },
        "breakdown": {
            "functional": _suite_breakdown("functional"),
            "security": _suite_breakdown("security"),
        },
        "retry_analysis": {
            "distribution": {
                "attempt_1": summary.attempt_1_successes,
                "attempt_2": summary.attempt_2_successes,
                "attempt_3": summary.attempt_3_successes,
                "escalated": summary.escalated_count,
                "not_recorded": 0,
            },
            "recovery_numerator": retry_rec_n,
            "recovery_denominator": entered_retry,
            "recovery_display": retry_rec_disp,
        },
        "escalation_analysis": {
            "escalated_count": len(esc_incidents),
            "escalation_rate_display": esc_rate_disp,
            "functional_escalations": sum(1 for i in esc_incidents if i["suite"] == "functional"),
            "security_escalations": sum(1 for i in esc_incidents if i["suite"] == "security"),
            "manually_resolved_count": 0,
            "unresolved_count": len(esc_incidents),
            "attempts_before_escalation": attempts_before_esc,
            "reasons": [{"reason": k, "count": v} for k, v in reasons_map.items()],
        },
        "baseline_comparison": {
            "available": False,
            "reason": "Comparable baseline and debate records are not stored for this scope. A comparison appears only when both use the same scenarios, success definition, eligibility rules and validation requirements.",
        },
        "incidents": incidents,
        "representative_evidence": incidents[:3],
        "executive_summary": (
            f"Evaluated {elig_n} eligible scenarios of {total_n} total in {evaluation_id} "
            f"({summary.functional_scenarios} functional, {summary.security_scenarios} security). "
            f"Autonomous remediation yield: {succ_n} of {elig_n} ({summary.eligible_scenario_rate * 100:.1f}%), "
            f"with {summary.attempt_1_successes} first-attempt successes, {retry_rec_n} retry recoveries, "
            f"and {summary.escalated_count} escalation(s)."
        ),
        "limitations": [
            "Baseline comparison is unavailable because no controlled single-agent baseline run exists on this benchmark scenario set.",
            f"Evaluation set is small (n = {elig_n} eligible scenarios); no statistical significance claims are implied.",
        ],
    }


def _build_operational_report(db: Session, single_run_id: Optional[str] = None) -> Optional[Dict[str, Any]]:
    if single_run_id:
        runs = db.query(Incident).filter(Incident.id == single_run_id).all()
        if not runs:
            return None
        evaluation_id = f"run:{single_run_id}"
        scope_label = f"Individual Run ({single_run_id})"
        scope_kind = "individual_run"
    else:
        from sqlalchemy import or_
        op_filter = or_(Incident.origin.in_(OPERATIONAL_ORIGINS), Incident.origin.is_(None))
        runs = db.query(Incident).filter(op_filter).order_by(Incident.timestamp.desc()).all()
        if not runs:
            return None
        evaluation_id = "operational_runs"
        scope_label = "Operational Dashboard Runs"
        scope_kind = "operational_aggregate"

    run_ids = [r.id for r in runs]
    resolutions = {r.run_id: r for r in db.query(HumanResolution).filter(HumanResolution.run_id.in_(run_ids)).all()}
    events_all = (
        db.query(ExecutionEvent)
        .filter(ExecutionEvent.run_id.in_(run_ids))
        .order_by(ExecutionEvent.seq.asc())
        .all()
    )
    events_by_run: Dict[str, List[ExecutionEvent]] = {rid: [] for rid in run_ids}
    for ev in events_all:
        events_by_run[ev.run_id].append(ev)

    incidents: List[Dict[str, Any]] = []
    for r in runs:
        evs = events_by_run.get(r.id, [])
        outcome_raw = (r.final_outcome or "pending").lower()
        pipeline = r.pipeline if r.pipeline in ("functional", "security") else (
            "security" if r.id.startswith("sec-") or r.diagnosis_category == "security_finding" else "functional"
        )
        is_escalated = outcome_raw in ("escalated", "security_escalated")
        res = resolutions.get(r.id)

        # Eligibility: terminal autonomous outcomes are eligible; pending/processing/ignored_flaky are excluded
        if outcome_raw in ("pending", "processing", "running", "queued"):
            eligibility = "excluded"
            exclusion_reason = "Incomplete run (no terminal outcome recorded)"
            classification = "incomplete"
            outcome_label = "Incomplete"
        elif outcome_raw == "ignored_flaky":
            eligibility = "excluded"
            exclusion_reason = "Classified as known flaky failure by Build Monitor"
            classification = "excluded"
            outcome_label = "Excluded from evaluation"
        elif outcome_raw == "timed_out":
            eligibility = "eligible"
            exclusion_reason = None
            classification = "timed_out"
            outcome_label = "Timed out"
        elif is_escalated:
            eligibility = "eligible"
            exclusion_reason = None
            classification = "escalated"
            outcome_label = "Escalated"
        elif outcome_raw == "clean_scan":
            eligibility = "eligible"
            exclusion_reason = None
            classification = "clean_scan"
            outcome_label = "Clean scan (0 findings)"
        elif outcome_raw in ("completed", "passed", "pr_opened", "remediated_locally", "security_pr_opened", "security_remediated_locally", "resolved"):
            eligibility = "eligible"
            exclusion_reason = None
            classification = "autonomous_success"
            outcome_label = "Autonomous remediation successful"
        else:
            eligibility = "eligible"
            exclusion_reason = None
            classification = "autonomous_failed"
            outcome_label = "Autonomous remediation failed"

        # Check deterministic validated flag on events
        validated_any = any(isinstance(e.details, dict) and e.details.get("validated") is True for e in evs)
        validation_ev_exists = any(
            e.event_type in ("sandbox_tests", "sandbox_tests_completed", "judge_decision", "reviewer_decision")
            for e in evs
        )
        validation_outcome = "Validated" if validated_any else ("Not validated" if validation_ev_exists else "Not run")

        # Attempts count
        att_nums = sorted({e.attempt if e.attempt is not None else e.round for e in evs if (e.attempt is not None or e.round is not None)})
        attempts_executed = r.attempts_made if (r.attempts_made and r.attempts_made > 0) else len(att_nums)

        esc_reason = None
        severity = None
        for e in evs:
            if e.event_type == "escalated":
                if isinstance(e.details, dict) and e.details.get("reason"):
                    esc_reason = str(e.details["reason"])
                elif e.summary:
                    esc_reason = e.summary
            if e.event_type == "finding_parsed" and isinstance(e.details, dict) and e.details.get("severity"):
                severity = str(e.details["severity"])

        incidents.append({
            "id": r.id,
            "run_id": r.id,
            "name": r.repo,
            "suite": pipeline,
            "category": r.diagnosis_category,
            "severity": severity,
            "attempts_executed": attempts_executed,
            "successful_attempt": attempts_executed if (classification == "autonomous_success" and attempts_executed > 0) else None,
            "outcome_classification": classification,
            "outcome_label": outcome_label,
            "validation_outcome": validation_outcome,
            "escalation_status": "escalated" if is_escalated else "not_escalated",
            "human_resolution_status": "resolved" if res else ("awaiting" if is_escalated else None),
            "escalation_reason": esc_reason,
            "eligibility": eligibility,
            "exclusion_reason": exclusion_reason,
            "repository": r.repo,
            "branch": r.branch,
            "timestamp": to_utc_iso(r.finished_at or r.timestamp),
            "summary": scrub_secrets(r.notes or f"Run outcome: {outcome_raw}"),
            "benchmark_attempts": [],
            "event_seqs": [e.seq for e in evs],
        })

    elig = [i for i in incidents if i["eligibility"] == "eligible"]
    excl = [i for i in incidents if i["eligibility"] == "excluded"]
    elig_n = len(elig)
    succ_n = sum(1 for i in elig if i["outcome_classification"] == "autonomous_success")
    att1_n = sum(1 for i in elig if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] == 1)
    entered_retry = elig_n - att1_n
    retry_rec_n = sum(1 for i in elig if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] > 1)
    esc_list = [i for i in elig if i["escalation_status"] == "escalated"]
    man_res_n = sum(1 for i in esc_list if i["human_resolution_status"] == "resolved")
    exclusion_reasons = sorted({i["exclusion_reason"] for i in excl if i["exclusion_reason"]})

    metrics: List[Dict[str, Any]] = []
    not_reported: List[Dict[str, str]] = [
        {"label": "REGRESSION RATE", "reason": "Operational runs do not record explicit per-attempt regression_detected booleans."},
    ]

    if elig_n > 0:
        y_pct, y_disp = _pct_str(succ_n, elig_n)
        metrics.append({
            "key": "autonomous_remediation_yield",
            "label": "AUTONOMOUS REMEDIATION YIELD",
            "value_display": f"{y_pct:.1f}%",
            "sample_display": y_disp,
            "numerator": succ_n,
            "denominator": elig_n,
            "percentage": y_pct,
            "sample_size": elig_n,
            "definition": "Proportion of eligible terminal operational runs remediated autonomously (manual resolutions are never counted as autonomous successes).",
            "calculation": "autonomous_successes / eligible_terminal_runs",
            "eligible_records": elig_n,
            "excluded_records": len(excl),
            "exclusion_reasons": exclusion_reasons,
            "evaluation_id": evaluation_id,
        })

        f_pct, f_disp = _pct_str(att1_n, elig_n)
        metrics.append({
            "key": "first_attempt_success_rate",
            "label": "FIRST-ATTEMPT SUCCESS RATE",
            "value_display": f"{f_pct:.1f}%",
            "sample_display": f_disp,
            "numerator": att1_n,
            "denominator": elig_n,
            "percentage": f_pct,
            "sample_size": elig_n,
            "definition": "Proportion of eligible runs succeeding on attempt 1.",
            "calculation": "attempt_1_successes / eligible_terminal_runs",
            "eligible_records": elig_n,
            "excluded_records": len(excl),
            "exclusion_reasons": exclusion_reasons,
            "evaluation_id": evaluation_id,
        })

        if entered_retry > 0:
            r_pct, r_disp = _pct_str(retry_rec_n, entered_retry)
            metrics.append({
                "key": "retry_recovery_rate",
                "label": "RETRY RECOVERY RATE",
                "value_display": f"{r_pct:.1f}%",
                "sample_display": r_disp,
                "numerator": retry_rec_n,
                "denominator": entered_retry,
                "percentage": r_pct,
                "sample_size": entered_retry,
                "definition": "Proportion of eligible runs failing attempt 1 that recovered on subsequent autonomous attempts.",
                "calculation": "retry_recoveries / (eligible_runs - attempt_1_successes)",
                "eligible_records": entered_retry,
                "excluded_records": att1_n + len(excl),
                "exclusion_reasons": exclusion_reasons,
                "evaluation_id": evaluation_id,
            })
        else:
            not_reported.append({"label": "RETRY RECOVERY RATE", "reason": "No eligible runs failed attempt 1 and entered retry."})

        e_pct, e_disp = _pct_str(len(esc_list), elig_n)
        metrics.append({
            "key": "escalation_rate",
            "label": "ESCALATION RATE",
            "value_display": f"{e_pct:.1f}%",
            "sample_display": e_disp,
            "numerator": len(esc_list),
            "denominator": elig_n,
            "percentage": e_pct,
            "sample_size": elig_n,
            "definition": "Proportion of eligible runs escalated for human intervention (includes runs later manually resolved).",
            "calculation": "escalated_runs / eligible_terminal_runs",
            "eligible_records": elig_n,
            "excluded_records": len(excl),
            "exclusion_reasons": exclusion_reasons,
            "evaluation_id": evaluation_id,
        })

        converged = [i for i in elig if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] > 0]
        if converged:
            avg_c = round(sum(i["attempts_executed"] for i in converged) / len(converged), 2)
            metrics.append({
                "key": "avg_attempts_to_convergence",
                "label": "AVG CONVERGENCE ATTEMPTS",
                "value_display": f"{avg_c:.2f}",
                "sample_display": f"n = {len(converged)} converged",
                "numerator": sum(i["attempts_executed"] for i in converged),
                "denominator": len(converged),
                "percentage": None,
                "sample_size": len(converged),
                "definition": "Mean recorded attempts across autonomously converged runs.",
                "calculation": "sum(attempts_executed) / converged_runs",
                "eligible_records": len(converged),
                "excluded_records": len(incidents) - len(converged),
                "exclusion_reasons": ["Non-converged and unnumbered runs excluded"],
                "evaluation_id": evaluation_id,
            })
        else:
            not_reported.append({"label": "AVG CONVERGENCE ATTEMPTS", "reason": "No eligible runs converged with recorded attempt numbers."})
    else:
        not_reported.append({"label": "ALL METRICS", "reason": "No eligible terminal runs in this scope."})

    def _op_breakdown(suite_name: str) -> Dict[str, Any]:
        all_s = [i for i in incidents if i["suite"] == suite_name]
        elig_s = [i for i in elig if i["suite"] == suite_name]
        n = len(elig_s)
        succ = sum(1 for i in elig_s if i["outcome_classification"] == "autonomous_success")
        a1 = sum(1 for i in elig_s if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] == 1)
        ret_d = n - a1
        ret_n = sum(1 for i in elig_s if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] > 1)
        esc_s = sum(1 for i in elig_s if i["escalation_status"] == "escalated")
        val_fail = sum(1 for i in elig_s if i["validation_outcome"] != "Validated")
        _, sd = _pct_str(succ, n)
        _, ad = _pct_str(a1, n)
        _, rd = _pct_str(ret_n, ret_d)
        _, ed = _pct_str(esc_s, n)
        out = {
            "scenarios": len(all_s),
            "eligible": n,
            "autonomous_success": succ,
            "autonomous_success_display": sd,
            "first_attempt": a1,
            "first_attempt_display": ad,
            "retry_recovery": ret_n,
            "retry_recovery_denominator": ret_d,
            "retry_recovery_display": rd,
            "escalated": esc_s,
            "escalated_display": ed,
            "validation_failures": val_fail,
        }
        if suite_name == "security":
            out["validation_evidence_categories"] = [
                "Sandbox unit tests",
                "Targeted Semgrep check",
                "Attacker retest",
                "Sandbox cleanup verification",
            ]
        return out

    not_rec_count = sum(1 for i in elig if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] == 0)
    attempts_before_esc: Dict[str, int] = {}
    reasons_map: Dict[str, int] = {}
    for inc in esc_list:
        k = f"Attempt {inc['attempts_executed']}" if inc["attempts_executed"] > 0 else "Not recorded"
        attempts_before_esc[k] = attempts_before_esc.get(k, 0) + 1
        r_text = inc.get("escalation_reason") or "No escalation reason was recorded."
        reasons_map[r_text] = reasons_map.get(r_text, 0) + 1

    _, esc_rate_disp = _pct_str(len(esc_list), elig_n)
    _, ret_disp = _pct_str(retry_rec_n, entered_retry)

    return {
        "evaluation_id": evaluation_id,
        "scope_label": scope_label,
        "scope_kind": scope_kind,
        "model_identifier": None,
        "model_provider": None,
        "timestamp": None,
        "total_scenarios": len(incidents),
        "eligible_scenarios": elig_n,
        "excluded_scenarios": len(excl),
        "metrics": metrics,
        "not_reported_metrics": not_reported,
        "methodology": {
            "eligibility_rules": "Terminal operational runs are eligible; incomplete/pending runs and known flaky ignores are excluded.",
            "success_definition": "Autonomous terminal success without escalation. Manual resolutions remain classified as escalated.",
            "validation_criteria": "Deterministic validation evidence from execution_events; judge approval alone never validates.",
            "retry_limits": "Configured per-run max_attempts (default 3).",
        },
        "breakdown": {
            "functional": _op_breakdown("functional"),
            "security": _op_breakdown("security"),
        },
        "retry_analysis": {
            "distribution": {
                "attempt_1": att1_n,
                "attempt_2": sum(1 for i in elig if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] == 2),
                "attempt_3": sum(1 for i in elig if i["outcome_classification"] == "autonomous_success" and i["attempts_executed"] >= 3),
                "escalated": len(esc_list),
                "not_recorded": not_rec_count,
            },
            "recovery_numerator": retry_rec_n,
            "recovery_denominator": entered_retry,
            "recovery_display": ret_disp,
        },
        "escalation_analysis": {
            "escalated_count": len(esc_list),
            "escalation_rate_display": esc_rate_disp,
            "functional_escalations": sum(1 for i in esc_list if i["suite"] == "functional"),
            "security_escalations": sum(1 for i in esc_list if i["suite"] == "security"),
            "manually_resolved_count": man_res_n,
            "unresolved_count": len(esc_list) - man_res_n,
            "attempts_before_escalation": attempts_before_esc,
            "reasons": [{"reason": k, "count": v} for k, v in reasons_map.items()],
        },
        "baseline_comparison": {
            "available": False,
            "reason": "Comparable baseline and debate records are not stored for this scope. A comparison appears only when both use the same scenarios, success definition, eligibility rules and validation requirements.",
        },
        "incidents": incidents,
        "representative_evidence": incidents[:3],
        "executive_summary": (
            f"Operational aggregate across {len(incidents)} recorded runs ({elig_n} eligible terminal, {len(excl)} excluded). "
            f"Autonomous remediation succeeded in {succ_n} of {elig_n} eligible runs; {len(esc_list)} escalated ({man_res_n} manually resolved)."
        ),
        "limitations": [
            "Operational dashboard runs mix repository origins and trigger types; use Benchmark Evaluation for controlled scenario metrics.",
            "Baseline comparison is unavailable for operational runs.",
        ],
    }


def get_evaluation_report(
    db: Session,
    evaluation_id: str,
    eligibility_filter: str = "all",
    type_filter: str = "all",
    outcome_filter: str = "all",
    escalation_filter: str = "all",
    sort_col: str = "scenario",
    sort_dir: str = "asc",
) -> Dict[str, Any]:
    valid_id = validate_evaluation_id(evaluation_id)

    if eligibility_filter not in ("all", "eligible", "excluded"):
        raise ReportServiceError(422, "INVALID_FILTER", "Invalid eligibility filter.")
    if type_filter not in ("all", "functional", "security"):
        raise ReportServiceError(422, "INVALID_FILTER", "Invalid type filter.")
    if escalation_filter not in ("all", "escalated", "not_escalated"):
        raise ReportServiceError(422, "INVALID_FILTER", "Invalid escalation filter.")
    if sort_col not in ("scenario", "attempts", "outcome"):
        raise ReportServiceError(422, "INVALID_SORT", "Invalid sort column.")
    if sort_dir not in ("asc", "desc"):
        raise ReportServiceError(422, "INVALID_SORT", "Invalid sort direction.")

    benchmarks = _discover_benchmark_summaries()
    if valid_id in benchmarks:
        report = _build_benchmark_report(valid_id, benchmarks[valid_id]["data"])
    elif valid_id == "operational_runs":
        report = _build_operational_report(db)
        if not report:
            raise ReportServiceError(404, "NOT_FOUND", "Evaluation not found.")
    elif valid_id.startswith("run:"):
        run_id = valid_id[4:]
        report = _build_operational_report(db, single_run_id=run_id)
        if not report:
            raise ReportServiceError(404, "NOT_FOUND", "Evaluation not found.")
    else:
        raise ReportServiceError(404, "NOT_FOUND", "Evaluation not found.")

    all_incidents: List[Dict[str, Any]] = report["incidents"]
    eligibility_counts = {
        "all": len(all_incidents),
        "eligible": sum(1 for i in all_incidents if i["eligibility"] == "eligible"),
        "excluded": sum(1 for i in all_incidents if i["eligibility"] == "excluded"),
    }
    outcome_options = sorted({i["outcome_classification"] for i in all_incidents})

    if outcome_filter != "all" and outcome_filter not in outcome_options:
        # Allow valid known outcome classifications even if count is 0
        known_outcomes = {"autonomous_success", "autonomous_failed", "escalated", "incomplete", "timed_out", "excluded"}
        if outcome_filter not in known_outcomes:
            raise ReportServiceError(422, "INVALID_FILTER", "Invalid outcome filter.")

    filtered = [
        i for i in all_incidents
        if (eligibility_filter == "all" or i["eligibility"] == eligibility_filter)
        and (type_filter == "all" or i["suite"] == type_filter)
        and (outcome_filter == "all" or i["outcome_classification"] == outcome_filter)
        and (escalation_filter == "all" or i["escalation_status"] == escalation_filter)
    ]

    reverse = sort_dir == "desc"
    if sort_col == "attempts":
        filtered.sort(key=lambda x: (x["attempts_executed"], x["id"]), reverse=reverse)
    elif sort_col == "outcome":
        filtered.sort(key=lambda x: (x["outcome_classification"], x["id"]), reverse=reverse)
    else:
        filtered.sort(key=lambda x: (x["name"], x["id"]), reverse=reverse)

    report["incidents"] = filtered
    report["eligibility_counts"] = eligibility_counts
    report["outcome_options"] = outcome_options
    return report

