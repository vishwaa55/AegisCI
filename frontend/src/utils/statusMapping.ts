export interface StatusDisplay {
  label: string;
  textClass: string;
  markerColor: 'green' | 'blue' | 'red' | 'neutral';
  dotClass: string;
}

export const BACKEND_STATUS_MAP: Record<string, Omit<StatusDisplay, 'dotClass'>> = {
  queued: {
    label: 'Queued',
    textClass: 'text-text-3',
    markerColor: 'neutral',
  },
  pending: {
    label: 'Pending',
    textClass: 'text-text-3',
    markerColor: 'neutral',
  },
  running: {
    label: 'Running',
    textClass: 'text-signal-blue',
    markerColor: 'blue',
  },
  processing: {
    label: 'Processing',
    textClass: 'text-signal-blue',
    markerColor: 'blue',
  },
  analyzing: {
    label: 'Analyzing',
    textClass: 'text-signal-blue',
    markerColor: 'blue',
  },
  patching: {
    label: 'Patching',
    textClass: 'text-signal-blue',
    markerColor: 'blue',
  },
  completed: {
    label: 'Completed',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  passed: {
    label: 'Passed',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  resolved: {
    label: 'Resolved',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  pr_opened: {
    label: 'PR Opened',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  security_pr_opened: {
    label: 'PR Opened',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  remediated_locally: {
    label: 'Completed',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  security_remediated_locally: {
    label: 'Completed',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  remediation_completed: {
    label: 'Completed',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  clean_scan: {
    label: 'Clean Scan',
    textClass: 'text-signal-green',
    markerColor: 'green',
  },
  failed: {
    label: 'Failed',
    textClass: 'text-signal-red',
    markerColor: 'red',
  },
  rejected: {
    label: 'Rejected',
    textClass: 'text-signal-red',
    markerColor: 'red',
  },
  error: {
    label: 'Error',
    textClass: 'text-signal-red',
    markerColor: 'red',
  },
  timed_out: {
    label: 'Failed',
    textClass: 'text-signal-red',
    markerColor: 'red',
  },
  escalated: {
    label: 'Escalated',
    textClass: 'text-text-2',
    markerColor: 'neutral',
  },
  security_escalated: {
    label: 'Escalated',
    textClass: 'text-text-2',
    markerColor: 'neutral',
  },
  ignored_flaky: {
    label: 'Ignored Flaky',
    textClass: 'text-text-2',
    markerColor: 'neutral',
  },
  proposed: {
    label: 'Proposed',
    textClass: 'text-signal-blue',
    markerColor: 'blue',
  },
  retry: {
    label: 'Retry',
    textClass: 'text-signal-blue',
    markerColor: 'blue',
  },
};

export function getDotClass(markerColor: 'green' | 'blue' | 'red' | 'neutral'): string {
  switch (markerColor) {
    case 'green':
      return 'bg-signal-green';
    case 'blue':
      return 'bg-signal-blue';
    case 'red':
      return 'bg-signal-red';
    case 'neutral':
    default:
      return 'bg-text-2';
  }
}

export function formatStatus(statusRaw: string | null | undefined): StatusDisplay {
  if (!statusRaw) {
    return {
      label: '-',
      textClass: 'text-text-3',
      markerColor: 'neutral',
      dotClass: 'bg-text-2',
    };
  }
  const key = statusRaw.toLowerCase().trim();
  if (key in BACKEND_STATUS_MAP) {
    const item = BACKEND_STATUS_MAP[key];
    return {
      ...item,
      dotClass: getDotClass(item.markerColor),
    };
  }
  // Unknown value renders raw text in text-3
  return {
    label: statusRaw,
    textClass: 'text-text-3',
    markerColor: 'neutral',
    dotClass: 'bg-text-2',
  };
}

export function getStatusColor(statusRaw: string | null | undefined): string {
  return formatStatus(statusRaw).textClass;
}

export function getStatusDisplay(statusRaw: string | null | undefined): string {
  return formatStatus(statusRaw).label;
}

export function getMarkerClass(color: 'green' | 'blue' | 'red' | 'neutral'): string {
  return getDotClass(color);
}

export const EVENT_TYPE_MAP: Record<string, string> = {
  failure_received: 'FAILURE INTAKE',
  build_monitor_triage: 'TRIAGE',
  flaky_detected: 'FLAKY TRIAGE',
  flaky_cleared: 'NOVEL FAILURE',
  log_preprocessing: 'LOG PREPROCESSING',
  diagnosis_started: 'DIAGNOSIS',
  diagnosis_completed: 'DIAGNOSIS',
  fix_proposed: 'PATCH PROPOSAL',
  patch_applied: 'PATCH APPLIED',
  patch_apply_failed: 'PATCH FAILED',
  sandbox_tests: 'SANDBOX TESTS',
  sandbox_tests_started: 'SANDBOX TESTS',
  sandbox_tests_completed: 'SANDBOX TESTS',
  reviewer_decision: 'REVIEWER',
  retry_started: 'RETRY',
  pr_created: 'PULL REQUEST',
  pr_failed: 'PULL REQUEST',
  escalated: 'ESCALATION',
  security_run_started: 'SECURITY RUN',
  semgrep_scan_started: 'SEMGREP SCAN',
  semgrep_scan_completed: 'SEMGREP SCAN',
  finding_parsed: 'FINDING INTAKE',
  attacker_analysis: 'ATTACK ANALYSIS',
  defender_proposal: 'DEFENDER PROPOSAL',
  candidate_selected: 'CANDIDATE SELECTION',
  targeted_semgrep_validation: 'SEMGREP VALIDATION',
  attacker_retest: 'ATTACK RETEST',
  sandbox_cleanup: 'SANDBOX CLEANUP',
  judge_decision: 'JUDGE DECISION',
  next_round_started: 'NEXT ROUND',
  final_outcome: 'FINAL OUTCOME',
};

export function formatEventType(eventTypeRaw: string): string {
  const key = eventTypeRaw.toLowerCase().trim();
  if (key in EVENT_TYPE_MAP) {
    return EVENT_TYPE_MAP[key];
  }
  return eventTypeRaw.toUpperCase().replace(/_/g, ' ');
}

export function formatUserFriendlyEventTitle(
  eventTypeRaw: string,
  agentRaw: string | null | undefined,
  statusRaw: string | null | undefined,
  fallbackTitle: string
): string {
  const key = (eventTypeRaw || '').toLowerCase().trim();
  const agent = (agentRaw || '').toLowerCase().trim();
  const st = (statusRaw || '').toLowerCase().trim();

  switch (key) {
    case 'security_run_started':
      return 'Security scan started';
    case 'semgrep_scan_started':
      return 'Scanning repository for security issues';
    case 'semgrep_scan_completed':
      return st === 'failed' ? 'Security scan failed' : 'Security scan completed';
    case 'finding_parsed':
      return 'Security issue identified';
    case 'attacker_analysis':
      return 'Checked whether the issue could be exploited';
    case 'defender_proposal':
      if (agent === 'defender_a') return 'Prepared repair option A';
      if (agent === 'defender_b') return 'Prepared repair option B';
      return 'Prepared repair option';
    case 'candidate_selected':
      return 'Selected repair option';
    case 'judge_decision':
      return 'Compared the proposed repairs';
    case 'targeted_semgrep_validation':
      return 'Re-scanned the proposed repair';
    case 'attacker_retest':
      return 'Checked whether the security issue was fixed';
    case 'sandbox_tests_started':
    case 'sandbox_tests_completed':
    case 'sandbox_tests':
      return 'Tested the proposed repair';
    case 'run_failed':
      return 'Execution stopped because of an error';
    case 'escalated':
      return 'Sent for human review';
    case 'pr_created':
      return 'Created pull request';
    case 'final_outcome':
      if (st === 'clean_scan') return 'Clean scan: no security issues found';
      if (st === 'completed' || st === 'passed') return 'Repair completed successfully';
      return fallbackTitle;
    default:
      return fallbackTitle;
  }
}

export interface PipelineStageConfig {
  id: string;
  label: string;
  index: string;
}

export const FUNCTIONAL_STAGES: PipelineStageConfig[] = [
  { id: 'intake', label: 'INTAKE', index: '01/05' },
  { id: 'diagnosis', label: 'DIAGNOSIS', index: '02/05' },
  { id: 'proposal', label: 'PROPOSAL', index: '03/05' },
  { id: 'verification', label: 'VERIFY', index: '04/05' },
  { id: 'resolution', label: 'RESOLVE', index: '05/05' },
];

export const SECURITY_STAGES: PipelineStageConfig[] = [
  { id: 'scan', label: 'SCAN', index: '01/05' },
  { id: 'attack', label: 'ATTACK', index: '02/05' },
  { id: 'defense', label: 'DEFENSE', index: '03/05' },
  { id: 'judge', label: 'JUDGE', index: '04/05' },
  { id: 'resolution', label: 'RESOLVE', index: '05/05' },
];

export function formatEscalationStatus(statusRaw: string | null | undefined): StatusDisplay {
  if (!statusRaw) {
    return {
      label: '-',
      textClass: 'text-text-3',
      markerColor: 'neutral',
      dotClass: 'bg-text-2',
    };
  }
  const key = statusRaw.toLowerCase().trim();
  if (key === 'awaiting' || key === 'awaiting_human_review') {
    return {
      label: 'AWAITING HUMAN REVIEW',
      textClass: 'text-text-2',
      markerColor: 'neutral',
      dotClass: 'bg-text-2',
    };
  }
  if (key === 'resolved' || key === 'manually_resolved') {
    return {
      label: 'MANUALLY RESOLVED',
      textClass: 'text-signal-green',
      markerColor: 'green',
      dotClass: 'bg-signal-green',
    };
  }
  if (key === 'escalated' || key === 'security_escalated') {
    return {
      label: 'ESCALATED',
      textClass: 'text-text-2',
      markerColor: 'neutral',
      dotClass: 'bg-text-2',
    };
  }
  return {
    label: statusRaw,
    textClass: 'text-text-3',
    markerColor: 'neutral',
    dotClass: 'bg-text-2',
  };
}

export function formatAttemptStatus(statusRaw: string | null | undefined): StatusDisplay | null {
  if (!statusRaw) return null;
  const key = statusRaw.toUpperCase().trim();
  switch (key) {
    case 'VALIDATED':
      return { label: 'VALIDATED', textClass: 'text-signal-green', markerColor: 'green', dotClass: 'bg-signal-green' };
    case 'FAILED':
      return { label: 'FAILED', textClass: 'text-signal-red', markerColor: 'red', dotClass: 'bg-signal-red' };
    case 'REJECTED':
      return { label: 'REJECTED', textClass: 'text-signal-red', markerColor: 'red', dotClass: 'bg-signal-red' };
    case 'RETRY':
      return { label: 'RETRY', textClass: 'text-signal-blue', markerColor: 'blue', dotClass: 'bg-signal-blue' };
    case 'INCOMPLETE':
      return { label: 'INCOMPLETE', textClass: 'text-text-2', markerColor: 'neutral', dotClass: 'bg-text-2' };
    default:
      return { label: statusRaw, textClass: 'text-text-3', markerColor: 'neutral', dotClass: 'bg-text-2' };
  }
}

export function validateReferenceUrl(urlRaw: string, repository: string, allowedHost: string = 'github.com'): string | null {
  const trimmed = urlRaw.trim();
  if (!trimmed) return null; // Optional
  if (trimmed.length > 2048) return 'Reference URL is too long.';

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'Enter a valid https URL.';
  }

  if (parsed.protocol !== 'https:') {
    return 'Reference URL must use https.';
  }
  if (parsed.username || parsed.password) {
    return 'Reference URL must not contain credentials.';
  }
  if (parsed.hostname.toLowerCase() !== allowedHost.toLowerCase()) {
    return `Reference URL host must be ${allowedHost}.`;
  }

  const repoParts = repository.split('/').filter(Boolean);
  const pathParts = parsed.pathname.split('/').filter(Boolean);
  if (
    repoParts.length !== 2 ||
    pathParts.length < 4 ||
    pathParts[0].toLowerCase() !== repoParts[0].toLowerCase() ||
    pathParts[1].toLowerCase() !== repoParts[1].toLowerCase() ||
    !['pull', 'commit', 'issues'].includes(pathParts[2].toLowerCase())
  ) {
    return `Reference URL must point to a pull, commit, or issue in ${repository}.`;
  }

  return null;
}


export function formatReportOutcome(classification: string | null | undefined): StatusDisplay {
  if (!classification) {
    return { label: '-', textClass: 'text-text-3', markerColor: 'neutral', dotClass: 'bg-text-2' };
  }
  const key = classification.toLowerCase().trim();
  switch (key) {
    case 'autonomous_success':
      return {
        label: 'AUTONOMOUS REMEDIATION SUCCESSFUL',
        textClass: 'text-signal-green',
        markerColor: 'green',
        dotClass: 'bg-signal-green',
      };
    case 'autonomous_failed':
      return {
        label: 'AUTONOMOUS REMEDIATION FAILED',
        textClass: 'text-signal-red',
        markerColor: 'red',
        dotClass: 'bg-signal-red',
      };
    case 'escalated':
      return {
        label: 'ESCALATED',
        textClass: 'text-text-2',
        markerColor: 'neutral',
        dotClass: 'bg-text-2',
      };
    case 'manually_resolved':
      return {
        label: 'MANUALLY RESOLVED',
        textClass: 'text-signal-green',
        markerColor: 'green',
        dotClass: 'bg-signal-green',
      };
    case 'incomplete':
      return {
        label: 'INCOMPLETE',
        textClass: 'text-text-2',
        markerColor: 'neutral',
        dotClass: 'bg-text-2',
      };
    case 'timed_out':
      return {
        label: 'TIMED OUT',
        textClass: 'text-signal-red',
        markerColor: 'red',
        dotClass: 'bg-signal-red',
      };
    case 'excluded':
      return {
        label: 'EXCLUDED FROM EVALUATION',
        textClass: 'text-text-3',
        markerColor: 'neutral',
        dotClass: 'bg-text-2',
      };
    default:
      return {
        label: classification,
        textClass: 'text-text-3',
        markerColor: 'neutral',
        dotClass: 'bg-text-2',
      };
  }
}
