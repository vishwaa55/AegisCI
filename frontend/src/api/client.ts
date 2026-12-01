import {
  HealthResponse,
  ValidationSuccessResponse,
  RunStartResponse,
  RunsListResponse,
  MonitorState,
  APIErrorResponse,
} from '../types';

const BASE_URL = import.meta.env.VITE_API_BASE_URL || '';

async function request<T>(path: string, options?: RequestInit): Promise<T> {
  const url = `${BASE_URL}${path}`;
  const response = await fetch(url, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
      ...options?.headers,
    },
  });

  const isJson = response.headers.get('content-type')?.includes('application/json');
  const data = isJson ? await response.json() : null;

  if (!response.ok) {
    const errorBody = data as APIErrorResponse;
    const message = errorBody?.error?.message || response.statusText || `Request failed with status ${response.status}`;
    const code = errorBody?.error?.code || `HTTP_${response.status}`;
    const error: any = new Error(message);
    error.code = code;
    error.status = response.status;
    error.response = data;
    throw error;
  }

  return data as T;
}

export const api = {
  getHealth: () => request<HealthResponse>('/api/health'),

  validateRepository: (repository: string, branch: string = 'main') =>
    request<ValidationSuccessResponse>('/api/repositories/validate', {
      method: 'POST',
      body: JSON.stringify({ repository, branch }),
    }),

  startRun: (repository: string, branch: string = 'main', pipeline: string = 'functional') => {
    const idempotencyKey = `run-${Date.now()}-${Math.random().toString(36).substring(2, 9)}`;
    return request<RunStartResponse>('/api/runs', {
      method: 'POST',
      headers: {
        'Idempotency-Key': idempotencyKey,
      },
      body: JSON.stringify({ repository, branch, pipeline }),
    });
  },

  getRuns: (limit: number = 50) => request<RunsListResponse>(`/api/runs?limit=${limit}`),

  getMonitor: (repository: string, branch: string = 'main') =>
    request<MonitorState>(`/api/monitors?repository=${encodeURIComponent(repository)}&branch=${encodeURIComponent(branch)}`),

  updateMonitor: (repository: string, branch: string = 'main', enabled: boolean = true) =>
    request<MonitorState>('/api/monitors', {
      method: 'PUT',
      body: JSON.stringify({ repository, branch, enabled }),
    }),

  getRun: (runId: string, signal?: AbortSignal) =>
    request<import('../types').RunDetailResponse>(`/api/runs/${encodeURIComponent(runId)}`, { signal }),

  getRunEvents: (runId: string, afterSeq: number = 0, limit: number = 100, signal?: AbortSignal) =>
    request<import('../types').RunEventsResponse>(
      `/api/runs/${encodeURIComponent(runId)}/events?after_seq=${afterSeq}&limit=${limit}`,
      { signal }
    ),

  getEventDetail: (runId: string, seq: number, signal?: AbortSignal) =>
    request<import('../types').EventDetail>(
      `/api/runs/${encodeURIComponent(runId)}/events/${seq}`,
      { signal }
    ),

  getRunReport: (runId: string, signal?: AbortSignal) =>
    request<any>(`/api/runs/${encodeURIComponent(runId)}/report`, { signal }),

  createPullRequest: (runId: string) =>
    request<{
      status: string;
      pr_url?: string | null;
      pr_number?: number | null;
      remediation_branch?: string | null;
      target_branch?: string | null;
      message?: string | null;
    }>(`/api/runs/${encodeURIComponent(runId)}/pull-request`, {
      method: 'POST',
    }),

  getEscalations: (
    params: {
      status?: string;
      pipeline?: string;
      sort?: string;
      limit?: number;
      cursor?: string | null;
    },
    signal?: AbortSignal
  ) => {
    const search = new URLSearchParams();
    if (params.status) search.set('status', params.status);
    if (params.pipeline) search.set('pipeline', params.pipeline);
    if (params.sort) search.set('sort', params.sort);
    if (params.limit) search.set('limit', String(params.limit));
    if (params.cursor) search.set('cursor', params.cursor);
    return request<import('../types').EscalationsListResponse>(`/api/escalations?${search.toString()}`, { signal });
  },

  getEscalationDetail: (incidentId: string, signal?: AbortSignal) =>
    request<import('../types').EscalationDetailResponse>(
      `/api/escalations/${encodeURIComponent(incidentId)}`,
      { signal }
    ),

  getEscalationAttempts: (incidentId: string, signal?: AbortSignal) =>
    request<import('../types').EscalationAttemptsResponse>(
      `/api/escalations/${encodeURIComponent(incidentId)}/attempts`,
      { signal }
    ),

  postEscalationResolution: (
    incidentId: string,
    payload: { note: string; reference_url: string | null },
    idempotencyKey: string
  ) =>
    request<import('../types').HumanResolutionData>(
      `/api/escalations/${encodeURIComponent(incidentId)}/resolution`,
      {
        method: 'POST',
        headers: {
          'Idempotency-Key': idempotencyKey,
        },
        body: JSON.stringify(payload),
      }
    ),

  getReportEvaluations: (signal?: AbortSignal) =>
    request<{ evaluations: import('../types').ReportEvaluationOption[] }>(
      '/api/reports/evaluations',
      { signal }
    ),

  getReportEvaluation: (
    evaluationId: string,
    params: {
      eligibility?: string;
      type?: string;
      outcome?: string;
      escalation?: string;
      sort?: string;
      dir?: string;
    } = {},
    signal?: AbortSignal
  ) => {
    const search = new URLSearchParams();
    if (params.eligibility) search.set('eligibility', params.eligibility);
    if (params.type) search.set('type', params.type);
    if (params.outcome) search.set('outcome', params.outcome);
    if (params.escalation) search.set('escalation', params.escalation);
    if (params.sort) search.set('sort', params.sort);
    if (params.dir) search.set('dir', params.dir);
    const qs = search.toString();
    return request<import('../types').ReportEvaluationResponse>(
      `/api/reports/evaluations/${encodeURIComponent(evaluationId)}${qs ? `?${qs}` : ''}`,
      { signal }
    );
  },

  fetchReportPdf: async (evaluationId: string, signal?: AbortSignal): Promise<Blob> => {
    const url = `${BASE_URL}/api/reports/evaluations/${encodeURIComponent(evaluationId)}/pdf`;
    const response = await fetch(url, { signal });
    if (!response.ok) {
      let msg = `PDF export failed (${response.status})`;
      try {
        const data = await response.json();
        if (data?.error?.message) msg = data.error.message;
      } catch {
        // ignore parse failure
      }
      const err: any = new Error(msg);
      err.status = response.status;
      throw err;
    }
    return response.blob();
  },
};
