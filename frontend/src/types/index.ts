export interface HealthResponse {
  database: 'ok' | 'error';
  github_auth: 'configured' | 'missing';
}

export interface ValidationSuccessResponse {
  repository: string;
  branch?: string;
  visibility: string;
  accessible: boolean;
  branch_exists: boolean;
  checked_at: string;
}

export interface APIErrorResponse {
  error: {
    code: string;
    message: string;
  };
}

export interface RunStartResponse {
  run_id: string;
  status: string;
  created_at: string;
}

export interface RunItem {
  run_id: string;
  repository: string;
  branch: string;
  commit_sha?: string | null;
  run_type: string;
  status: string;
  current_stage?: string | null;
  origin?: string | null;
  started_at?: string | null;
  finished_at?: string | null;
  created_at: string;
}

export type RunSummary = RunItem;

export interface RunsListResponse {
  total: number;
  items: RunItem[];
}

export interface MonitorState {
  repository: string;
  branch: string;
  enabled: boolean;
  status: string;
  hook_id: string | null;
  hook_url: string | null;
  last_error: string | null;
}

export interface RunOutcome {
  label: string | null;
  summary: string | null;
}

export interface RunDetailResponse {
  repository: string;
  branch: string;
  pipeline: 'functional' | 'security';
  run_type: 'manual' | 'webhook';
  status: string;
  is_terminal: boolean;
  created_at: string | null;
  started_at: string | null;
  finished_at: string | null;
  outcome: RunOutcome;
  pr_url: string | null;
  max_attempts: number;
  last_event_seq: number;
  failed_event_writes: number;
}

export interface TimelineEvent {
  seq: number;
  event_id: string;
  created_at: string | null;
  event_type: string;
  stage: string;
  agent: string | null;
  attempt: number | null;
  round: number | null;
  status: string | null;
  title: string;
  summary: string;
  has_details: boolean;
  [key: string]: any;
}

export interface RunEventsResponse {
  events: TimelineEvent[];
  next_after_seq: number;
  has_more: boolean;
}

export interface EventDetail extends TimelineEvent {
  run_id: string;
  details: Record<string, any> | null;
  truncated: boolean;
  error: string | null;
  [key: string]: any;
}

export interface EscalationItem {
  incident_id: string;
  run_id: string;
  repository: string;
  branch: string | null;
  pipeline: 'functional' | 'security';
  category: string | null;
  severity: string | null;
  escalated_at: string | null;
  escalated_at_source: 'event' | 'run_end';
  escalation_reason: string | null;
  attempts_used: number;
  max_attempts: number | null;
  resolution_status: 'awaiting' | 'resolved';
  original_status: string;
  outcome: RunOutcome | null;
}

export interface EscalationsListResponse {
  items: EscalationItem[];
  counts: {
    all: number;
    awaiting: number;
    resolved: number;
  };
  next_cursor: string | null;
  has_more: boolean;
}

export interface HumanResolutionData {
  incident_id?: string;
  note: string;
  reference_url: string | null;
  created_at: string | null;
}

export interface EscalationDetailResponse extends EscalationItem {
  controller_decision: string | null;
  termination_condition: string | null;
  last_failed_validation: string | null;
  rejection_rationale: string | null;
  final_attempt_outcome: string | null;
  pr_url: string | null;
  finished_at: string | null;
  resolution: HumanResolutionData | null;
}

export interface EscalationAttempt {
  label_kind: 'attempt' | 'round';
  number: number;
  candidate: string | null;
  status: string | null;
  validated: boolean | null;
  outcome: {
    label: string | null;
    summary: string | null;
  };
  timestamp: string | null;
  event_seqs: number[];
  retry_reason: string | null;
  feedback: string | null;
}

export interface EscalationAttemptsResponse {
  attempts: EscalationAttempt[];
  final_candidate: {
    status: string | null;
    label_kind: 'attempt' | 'round';
    number: number;
  } | null;
  stop_reason: string | null;
}

export interface ReportEvaluationOption {
  evaluation_id: string;
  label: string;
  scope_kind: string;
  model_identifier: string | null;
  timestamp: string | null;
  total_scenarios: number;
  eligible_scenarios: number | null;
}

export interface ReportMetric {
  key: string;
  label: string;
  value_display: string;
  sample_display: string;
  numerator: number;
  denominator: number;
  percentage: number | null;
  sample_size: number;
  definition: string;
  calculation: string;
  eligible_records: number;
  excluded_records: number;
  exclusion_reasons: string[];
  evaluation_id: string;
}

export interface ReportSuiteBreakdown {
  scenarios: number;
  eligible: number;
  autonomous_success: number;
  autonomous_success_display: string;
  first_attempt: number;
  first_attempt_display: string;
  retry_recovery: number;
  retry_recovery_denominator: number;
  retry_recovery_display: string;
  escalated: number;
  escalated_display: string;
  validation_failures: number;
  validation_evidence_categories?: string[];
}

export interface ReportIncidentItem {
  id: string;
  run_id: string | null;
  name: string;
  suite: 'functional' | 'security';
  category: string | null;
  severity: string | null;
  attempts_executed: number;
  successful_attempt: number | null;
  outcome_classification: string;
  outcome_label: string;
  validation_outcome: string;
  escalation_status: string;
  human_resolution_status: string | null;
  escalation_reason: string | null;
  eligibility: 'eligible' | 'excluded';
  exclusion_reason: string | null;
  repository: string;
  branch: string | null;
  timestamp: string | null;
  summary: string;
  benchmark_attempts?: Array<Record<string, any>>;
  event_seqs?: number[];
}

export interface ReportEvaluationResponse {
  evaluation_id: string;
  scope_label: string;
  scope_kind: string;
  model_identifier: string | null;
  model_provider: string | null;
  timestamp: string | null;
  total_scenarios: number;
  eligible_scenarios: number;
  excluded_scenarios: number;
  eligibility_counts: {
    all: number;
    eligible: number;
    excluded: number;
  };
  outcome_options: string[];
  metrics: ReportMetric[];
  not_reported_metrics: Array<{ label: string; reason: string }>;
  methodology: {
    eligibility_rules: string;
    success_definition: string;
    validation_criteria: string;
    retry_limits: string;
  };
  breakdown: {
    functional: ReportSuiteBreakdown;
    security: ReportSuiteBreakdown;
  };
  retry_analysis: {
    distribution: {
      attempt_1: number;
      attempt_2: number;
      attempt_3: number;
      escalated: number;
      not_recorded: number;
    };
    recovery_numerator: number;
    recovery_denominator: number;
    recovery_display: string;
  };
  escalation_analysis: {
    escalated_count: number;
    escalation_rate_display: string;
    functional_escalations: number;
    security_escalations: number;
    manually_resolved_count: number;
    unresolved_count: number;
    attempts_before_escalation: Record<string, number>;
    reasons: Array<{ reason: string; count: number }>;
  };
  baseline_comparison: {
    available: boolean;
    reason?: string;
    shared_scenarios?: number;
    rows?: Array<{
      metric: string;
      baseline: string;
      debate: string;
      difference: string | null;
    }>;
  };
  incidents: ReportIncidentItem[];
  representative_evidence: ReportIncidentItem[];
  executive_summary: string;
  limitations: string[];
}
