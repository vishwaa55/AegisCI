from typing import Any, Dict, List, Optional
from typing_extensions import TypedDict


class AegisAgentState(TypedDict):
    """
    LangGraph State representation passed across AegisCI agents.
    Covers both the functional CI-repair workflow and the security-debate workflow.
    """
    # ── Incident Identification ──────────────────────────────────────────────
    incident_id: str
    repo: str
    commit_sha: str
    branch: str
    run_id: str

    # ── Input logs (functional CI failure) ───────────────────────────────────
    raw_logs: str
    cleaned_logs: str

    # ── Agent 1: Build-Monitor Triage ────────────────────────────────────────
    is_flaky_ignored: bool
    flaky_reason: Optional[str]

    # ── Agent 2: Diagnosis ───────────────────────────────────────────────────
    diagnosis_category: Optional[str]   # root-cause or primary category
    symptom_category: Optional[str]     # test_assertion_failure | runtime_error | dependency_error | lint_error
    root_cause_category: Optional[str]  # null_dereference | missing_key_access | arithmetic_logic_error | etc.
    allowed_target_paths: Optional[List[str]]  # Hard allowlist of targets diagnosis may select
    diagnosis_confidence: float
    affected_files: List[str]
    evidence: str

    # ── Agent 3: Fix-Proposer (functional) ───────────────────────────────────
    current_patch: Optional[str]
    guardrail_passed: bool
    guardrail_error: Optional[str]
    rejection_memory_context: str       # Retrieved ChromaDB entries injected into prompt
    retry_feedback: Optional[Dict[str, Any]]     # Structured feedback from previous failed attempt
    previous_failures: Optional[List[Dict[str, Any]]] # History of past attempt failures in scenario

    # ── Agent 4: Reviewer & Execution Sandbox ────────────────────────────────
    current_attempt: int
    max_attempts: int
    patch_history: List[Dict[str, Any]]
    test_passed: bool
    test_output: str

    # ── Security Workflow ─────────────────────────────────────────────────────
    # Findings list: each is a dict representation of SecurityFinding
    security_findings: List[Dict[str, Any]]
    active_finding_id: Optional[str]      # The finding currently being remediated

    # Attacker Agent output
    attacker_assessment: Optional[Dict[str, Any]]   # dict of AttackerAssessment

    # Defender A and Defender B proposals (dict of DefenderProposal)
    defender_a_proposal: Optional[Dict[str, Any]]
    defender_b_proposal: Optional[Dict[str, Any]]
    debate_history: List[Dict[str, Any]]  # list of {round, defender_a, defender_b}

    # Judge Agent output
    judge_decision: Optional[Dict[str, Any]]        # dict of JudgeDecision
    security_remediation_round: int                 # 1-3
    max_security_rounds: int

    # ── Final Result ─────────────────────────────────────────────────────────
    final_outcome: str    # pending | pr_opened | escalated | ignored_flaky | security_pr_opened | security_escalated
    pr_link: Optional[str]
    pr_branch: Optional[str]
    summary_notes: str

    # ── Optional Workspace Directory (for isolated runner execution) ──────────
    workspace_dir: Optional[str]
    single_proposal_cycle: Optional[bool]  # Forces exactly 1 proposal-and-review cycle when outer controller manages retries
    benchmark_mode: Optional[bool]         # Disables internal nested retries in benchmark runner

    # ── Audit trail ──────────────────────────────────────────────────────────
    agent_execution_log: List[Dict[str, Any]]  # timestamped agent events
