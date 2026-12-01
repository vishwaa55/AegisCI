import React, { useEffect, useState, useCallback, useRef } from 'react';
import { api } from '../../api/client';
import type {
  EscalationDetailResponse,
  EscalationAttemptsResponse,
  EventDetail,
  HumanResolutionData,
} from '../../types';
import { formatEscalationStatus, formatAttemptStatus } from '../../utils/statusMapping';
import { AttemptRow } from './AttemptRow';
import { HumanResolutionPanel } from './HumanResolutionPanel';

interface EscalationDetailViewProps {
  incidentId: string;
  onBackToList: () => void;
  onOpenInLive: (runId: string) => void;
  onUpdateFooterState?: (state: {
    lastUpdatedTime: string | null;
    onRefresh: () => void;
  }) => void;
}

export const EscalationDetailView: React.FC<EscalationDetailViewProps> = ({
  incidentId,
  onBackToList,
  onOpenInLive,
  onUpdateFooterState,
}) => {
  const [detail, setDetail] = useState<EscalationDetailResponse | null>(null);
  const [attemptsData, setAttemptsData] = useState<EscalationAttemptsResponse | null>(null);
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [detailError, setDetailError] = useState<boolean>(false);
  const [attemptsError, setAttemptsError] = useState<boolean>(false);
  const [lastUpdatedTime, setLastUpdatedTime] = useState<string | null>(null);

  const [expandedAttempts, setExpandedAttempts] = useState<Set<number>>(new Set());
  const [eventsBySeq, setEventsBySeq] = useState<Map<number, EventDetail>>(new Map());
  const [loadingAttemptNums, setLoadingAttemptNums] = useState<Set<number>>(new Set());
  const [errorAttemptNums, setErrorAttemptNums] = useState<Set<number>>(new Set());
  const [expandedTextKeys, setExpandedTextKeys] = useState<Record<string, boolean>>({});

  const noteInputRef = useRef<HTMLTextAreaElement>(null);

  const formatNow = () =>
    new Date().toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

  const fetchDetailAndAttempts = useCallback(async () => {
    setIsLoading(true);
    setErrorStatus(null);
    setDetailError(false);
    setAttemptsError(false);

    const controller = new AbortController();
    const [detailRes, attemptsRes] = await Promise.allSettled([
      api.getEscalationDetail(incidentId, controller.signal),
      api.getEscalationAttempts(incidentId, controller.signal),
    ]);

    if (detailRes.status === 'rejected') {
      const err: any = detailRes.reason;
      if (err?.status === 422 || err?.status === 404) {
        setErrorStatus(err.status);
      } else {
        setDetailError(true);
      }
      setIsLoading(false);
      return;
    }

    setDetail(detailRes.value);
    if (attemptsRes.status === 'fulfilled') {
      setAttemptsData(attemptsRes.value);
    } else {
      setAttemptsError(true);
    }

    setLastUpdatedTime(formatNow());
    setIsLoading(false);
  }, [incidentId]);

  const retryAttemptsOnly = useCallback(async () => {
    setAttemptsError(false);
    try {
      const att = await api.getEscalationAttempts(incidentId);
      setAttemptsData(att);
      setLastUpdatedTime(formatNow());
    } catch {
      setAttemptsError(true);
    }
  }, [incidentId]);

  useEffect(() => {
    fetchDetailAndAttempts();
  }, [fetchDetailAndAttempts]);

  useEffect(() => {
    if (onUpdateFooterState) {
      onUpdateFooterState({
        lastUpdatedTime,
        onRefresh: fetchDetailAndAttempts,
      });
    }
  }, [lastUpdatedTime, fetchDetailAndAttempts, onUpdateFooterState]);

  const loadEvidenceForAttempt = async (attemptNum: number, seqs: number[]) => {
    if (!detail) return;
    const missingSeqs = seqs.filter((s) => !eventsBySeq.has(s));
    if (missingSeqs.length === 0) return;

    setLoadingAttemptNums((prev) => new Set(prev).add(attemptNum));
    setErrorAttemptNums((prev) => {
      const next = new Set(prev);
      next.delete(attemptNum);
      return next;
    });

    try {
      const fetched = await Promise.all(
        missingSeqs.map((seq) => api.getEventDetail(detail.run_id, seq))
      );
      setEventsBySeq((prev) => {
        const next = new Map(prev);
        for (const ev of fetched) {
          next.set(ev.seq, ev);
        }
        return next;
      });
    } catch {
      setErrorAttemptNums((prev) => new Set(prev).add(attemptNum));
    } finally {
      setLoadingAttemptNums((prev) => {
        const next = new Set(prev);
        next.delete(attemptNum);
        return next;
      });
    }
  };

  const handleToggleAttempt = (attemptNum: number, seqs: number[]) => {
    if (expandedAttempts.has(attemptNum)) {
      setExpandedAttempts((prev) => {
        const next = new Set(prev);
        next.delete(attemptNum);
        return next;
      });
    } else {
      setExpandedAttempts((prev) => new Set(prev).add(attemptNum));
      loadEvidenceForAttempt(attemptNum, seqs);
    }
  };

  const handleExpandAll = () => {
    if (!attemptsData) return;
    const allNums = new Set(attemptsData.attempts.map((a) => a.number));
    setExpandedAttempts(allNums);
    for (const a of attemptsData.attempts) {
      loadEvidenceForAttempt(a.number, a.event_seqs);
    }
  };

  const handleCollapseAll = () => {
    setExpandedAttempts(new Set());
  };

  const handleScrollToResolution = () => {
    const el = document.getElementById('human-resolution-panel');
    el?.scrollIntoView({ behavior: 'smooth' });
    setTimeout(() => noteInputRef.current?.focus(), 300);
  };

  const handleResolutionRecorded = (res: HumanResolutionData) => {
    setDetail((prev) =>
      prev ? { ...prev, resolution_status: 'resolved', resolution: res } : prev
    );
  };

  // Error states (4.16)
  if (errorStatus === 422) {
    return (
      <div className="max-w-[960px] mx-auto py-20 text-center space-y-4">
        <h2 className="text-2xl font-light text-text">This incident ID is not valid.</h2>
        <button
          type="button"
          onClick={onBackToList}
          className="font-mono text-sm text-text-2 hover:text-text border border-line-strong px-4 py-2 bg-transparent cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
        >
          Back to escalations
        </button>
      </div>
    );
  }

  if (errorStatus === 404) {
    return (
      <div className="max-w-[960px] mx-auto py-20 text-center space-y-4">
        <h2 className="text-2xl font-light text-text">Incident not found or not escalated.</h2>
        <button
          type="button"
          onClick={onBackToList}
          className="font-mono text-sm text-text-2 hover:text-text border border-line-strong px-4 py-2 bg-transparent cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
        >
          Back to escalations
        </button>
      </div>
    );
  }

  if (detailError) {
    return (
      <div className="max-w-[960px] mx-auto py-20 text-center space-y-4">
        <div className="flex items-center justify-center gap-2">
          <span className="w-2 h-2 rounded-full bg-signal-red" />
          <span className="font-mono text-sm text-signal-red">Couldn't load incident record.</span>
        </div>
        <div className="flex items-center justify-center gap-4">
          <button
            type="button"
            onClick={fetchDetailAndAttempts}
            className="font-mono text-sm text-text border border-line-strong px-4 py-2 bg-transparent cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            Retry
          </button>
          <button
            type="button"
            onClick={onBackToList}
            className="font-mono text-sm text-text-2 hover:text-text bg-transparent border-none cursor-pointer"
          >
            Back to escalations
          </button>
        </div>
      </div>
    );
  }

  const formatTs = (iso: string | null) => {
    if (!iso) return '—';
    try {
      const d = new Date(iso);
      return d.toLocaleString([], {
        month: 'short',
        day: '2-digit',
        hour12: false,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
      });
    } catch {
      return iso;
    }
  };

  if (isLoading && !detail) {
    return (
      <div className="max-w-[960px] mx-auto pt-8 space-y-8">
        <div className="flex items-center justify-between">
          <button
            type="button"
            onClick={onBackToList}
            className="font-mono text-[13px] text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer"
          >
            ← Escalations
          </button>
        </div>
        <div className="border-y border-line divide-y divide-line" aria-busy="true">
          <div className="h-[56px] px-4 flex items-center telemetry text-text-3">Loading incident record.</div>
          <div className="h-[56px] px-4 flex items-center telemetry text-text-3">Loading incident record.</div>
          <div className="h-[56px] px-4 flex items-center telemetry text-text-3">Loading incident record.</div>
        </div>
      </div>
    );
  }

  if (!detail) return null;

  const statusDisplay = formatEscalationStatus(detail.resolution_status);
  const attemptsList = attemptsData?.attempts || [];
  const attemptsLabel = detail.max_attempts
    ? `${String(detail.attempts_used).padStart(2, '0')} OF ${String(detail.max_attempts).padStart(2, '0')}`
    : `${String(detail.attempts_used).padStart(2, '0')} ATTEMPTS`;

  const sectionAFields = [
    { label: 'Incident ID', value: detail.incident_id, mono: true },
    { label: 'Repository', value: detail.repository, mono: true },
    { label: 'Branch', value: detail.branch, mono: true },
    { label: 'Incident type', value: detail.pipeline === 'security' ? 'Security' : 'Functional' },
    { label: 'Category', value: detail.category },
    { label: 'Severity', value: detail.severity, mono: true },
    {
      label: 'Escalated',
      value: detail.escalated_at
        ? `${formatTs(detail.escalated_at)} (${detail.escalated_at_source === 'run_end' ? 'run end' : 'event'})`
        : null,
      mono: true,
    },
    { label: 'Escalation status', value: statusDisplay.label },
    { label: 'Original run ID', value: detail.run_id, isRunLink: true },
    {
      label: 'Final pipeline outcome',
      value: detail.outcome
        ? [detail.outcome.label, detail.outcome.summary].filter(Boolean).join(' — ')
        : null,
      long: true,
    },
  ].filter((f) => f.value !== null && f.value !== undefined && f.value !== '');

  const controllerDetails = [
    { label: 'Controller decision', value: detail.controller_decision },
    { label: 'Termination condition', value: detail.termination_condition },
    { label: 'Last failed validation', value: detail.last_failed_validation, long: true },
    { label: 'Rejection rationale', value: detail.rejection_rationale, long: true },
    { label: 'Final attempt outcome', value: detail.final_attempt_outcome, long: true },
  ].filter((f) => f.value !== null && f.value !== undefined && f.value !== '');

  const finalCandidateStatus = attemptsData?.final_candidate?.status
    ? formatAttemptStatus(attemptsData.final_candidate.status)
    : null;

  return (
    <div className="max-w-[960px] mx-auto pt-8 space-y-12">
      {/* 4.6 Incident strip */}
      <header className="space-y-6">
        <div className="flex items-center justify-between gap-4">
          <button
            type="button"
            onClick={onBackToList}
            className="font-mono text-[13px] text-text-2 hover:text-text transition-colors bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            ← Escalations
          </button>
          <button
            type="button"
            onClick={() => onOpenInLive(detail.run_id)}
            className="font-mono text-[13px] text-text-2 hover:text-text transition-colors bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            Open in Live execution ↗
          </button>
        </div>

        <div className="inline-flex items-center gap-2 border border-line-strong px-2.5 py-1">
          <span className="telemetry text-text-3">INCIDENT</span>
          <span className="font-mono text-[13px] text-text-2">{detail.incident_id}</span>
        </div>

        <div className="overflow-hidden flex flex-wrap items-baseline gap-x-4 gap-y-1">
          <h1 className="text-[clamp(2.5rem,5vw,4.5rem)] font-bold tracking-[-0.04em] leading-[1.0] text-text motion-safe:animate-[maskReveal_650ms_cubic-bezier(0.16,1,0.3,1)_forwards]">
            {detail.repository}
          </h1>
          {detail.branch && (
            <span className="font-mono text-[13px] text-text-2">on {detail.branch}</span>
          )}
        </div>

        {/* 5-cell Matrix */}
        <div className="border-y border-line grid grid-cols-2 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-line">
          <div className="py-3 px-4">
            <div className="telemetry text-text-3 mb-1">Status</div>
            <div className="flex items-center gap-2">
              <span className={`w-[6px] h-[6px] shrink-0 ${statusDisplay.dotClass}`} />
              <span className="text-[15px] text-text">{statusDisplay.label}</span>
            </div>
          </div>
          <div className="py-3 px-4">
            <div className="telemetry text-text-3 mb-1">Pipeline</div>
            <div className="text-[15px] text-text capitalize">{detail.pipeline}</div>
          </div>
          <div className="py-3 px-4">
            <div className="telemetry text-text-3 mb-1">Escalated</div>
            <div className="text-[15px] text-text font-mono">{formatTs(detail.escalated_at)}</div>
          </div>
          <div className="py-3 px-4">
            <div className="telemetry text-text-3 mb-1">Attempts</div>
            <div className="text-[15px] text-text font-mono">
              {detail.max_attempts ? `${detail.attempts_used} of ${detail.max_attempts}` : detail.attempts_used}
            </div>
          </div>
          <div className="py-3 px-4 col-span-2 md:col-span-1 flex items-center justify-between gap-2">
            <div>
              <div className="telemetry text-text-3 mb-1">Outcome</div>
              <div className="text-[15px] text-text">{detail.outcome?.label || '—'}</div>
            </div>
          </div>
        </div>

        {detail.resolution_status === 'awaiting' && (
          <div className="flex justify-end">
            <button
              type="button"
              onClick={handleScrollToResolution}
              className="font-mono text-[13px] text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
            >
              Record resolution ↓
            </button>
          </div>
        )}
      </header>

      {/* 4.7 Incident details (section A) */}
      <section aria-label="Incident details" className="bg-surface border border-line p-6 md:p-8">
        <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-5">
          {sectionAFields.map((field) => (
            <div key={field.label} className={field.long ? 'md:col-span-2 space-y-1' : 'space-y-1'}>
              <dt className="telemetry text-text-3">{field.label}</dt>
              <dd className={field.mono ? 'font-mono text-[13px] text-text' : 'text-[16px] text-text-2'}>
                {field.isRunLink ? (
                  <button
                    type="button"
                    onClick={() => onOpenInLive(detail.run_id)}
                    className="font-mono text-[13px] text-text hover:underline bg-transparent border-none p-0 cursor-pointer"
                  >
                    {field.value} ↗
                  </button>
                ) : field.long && String(field.value).length > 260 ? (
                  <div>
                    <div className={expandedTextKeys[field.label] ? '' : 'line-clamp-6'}>
                      {String(field.value)}
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        setExpandedTextKeys((p) => ({ ...p, [field.label]: !p[field.label] }))
                      }
                      className="mt-1 font-mono text-[12px] text-text hover:underline bg-transparent border-none p-0 cursor-pointer"
                    >
                      {expandedTextKeys[field.label] ? 'Show less' : 'Show full text'}
                    </button>
                  </div>
                ) : (
                  String(field.value)
                )}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      {/* 4.8 Why AegisCI escalated (section B) */}
      <section
        aria-label="Why AegisCI escalated"
        className="border-y border-line-strong py-8 px-2 md:px-4 space-y-6"
      >
        <div className="flex items-center gap-2.5">
          <span className="w-[6px] h-[6px] bg-text-2 shrink-0" aria-hidden="true" />
          <span className="telemetry text-text-3">WHY AEGISCI ESCALATED</span>
        </div>

        {detail.escalation_reason ? (
          <p className="text-[18px] font-medium leading-[1.5] text-text whitespace-pre-wrap">
            {detail.escalation_reason}
          </p>
        ) : (
          <p className="text-[16px] text-text-2">
            No escalation reason was recorded for this incident.
          </p>
        )}

        {controllerDetails.length > 0 && (
          <dl className="divide-y divide-line border-t border-line pt-2">
            {controllerDetails.map((row) => {
              const strVal = String(row.value);
              const isLong = row.long && strVal.length > 260;
              return (
                <div key={row.label} className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                  <dt className="telemetry text-text-3">{row.label}</dt>
                  <dd className="md:col-span-2 text-[16px] text-text-2 whitespace-pre-wrap leading-[1.55]">
                    {isLong ? (
                      <>
                        <div className={expandedTextKeys[row.label] ? '' : 'line-clamp-6'}>{strVal}</div>
                        <button
                          type="button"
                          onClick={() =>
                            setExpandedTextKeys((p) => ({ ...p, [row.label]: !p[row.label] }))
                          }
                          className="mt-1 font-mono text-[12px] text-text hover:underline bg-transparent border-none p-0 cursor-pointer"
                        >
                          {expandedTextKeys[row.label] ? 'Show less' : 'Show full text'}
                        </button>
                      </>
                    ) : (
                      strVal
                    )}
                  </dd>
                </div>
              );
            })}
          </dl>
        )}
      </section>

      {/* 4.9 Attempt history (section C) */}
      <section aria-label="Attempt history" className="space-y-4">
        <div className="flex items-center justify-between pb-3 border-b border-line">
          <div className="flex items-center gap-4">
            <span className="telemetry text-text-3">ATTEMPT HISTORY</span>
            <span className="telemetry text-text-2">{attemptsLabel}</span>
          </div>
          {attemptsList.length > 0 && (
            <div className="flex items-center gap-4">
              <button
                type="button"
                onClick={handleExpandAll}
                className="telemetry text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer"
              >
                Expand all
              </button>
              <button
                type="button"
                onClick={handleCollapseAll}
                className="telemetry text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer"
              >
                Collapse all
              </button>
            </div>
          )}
        </div>

        {attemptsData?.final_candidate && finalCandidateStatus && (
          <p className="text-[14px] text-text-2">
            Final candidate:{' '}
            <span className={`font-mono ${finalCandidateStatus.textClass}`}>
              {finalCandidateStatus.label}
            </span>{' '}
            in {attemptsData.final_candidate.label_kind === 'round' ? 'ROUND' : 'ATTEMPT'}{' '}
            {attemptsData.final_candidate.number}.
          </p>
        )}

        {attemptsError ? (
          <div className="py-8 border border-line bg-surface px-6 flex items-center justify-between">
            <span className="text-sm text-signal-red">Attempt history could not be loaded.</span>
            <button
              type="button"
              onClick={retryAttemptsOnly}
              className="telemetry text-text border border-line-strong px-3 py-1.5 bg-transparent cursor-pointer"
            >
              Retry
            </button>
          </div>
        ) : attemptsList.length > 0 ? (
          <div className="relative">
            {/* 1px spine through 72px index column */}
            <div
              aria-hidden="true"
              className="hidden md:block absolute left-[36px] top-0 bottom-0 w-[1px] bg-line pointer-events-none"
            />

            <div>
              {attemptsList.map((att, idx) => {
                const isFinal = idx === attemptsList.length - 1;
                return (
                  <React.Fragment key={`${att.label_kind}-${att.number}`}>
                    {idx > 0 && att.retry_reason && (
                      <div className="w-full border-t border-line-strong py-3 px-4 md:pl-[72px] bg-[#080808] relative">
                        <div className="flex items-center gap-2">
                          <span className="w-[6px] h-[6px] bg-signal-blue" />
                          <span className="telemetry text-text-2">
                            RETRY · {att.label_kind === 'round' ? 'ROUND' : 'ATTEMPT'}{' '}
                            {String(att.number).padStart(2, '0')}
                          </span>
                        </div>
                        <p className="text-xs text-text-3 mt-1">{att.retry_reason}</p>
                      </div>
                    )}

                    <AttemptRow
                      attempt={att}
                      maxAttempts={detail.max_attempts}
                      isFinalAttempt={isFinal}
                      isExpanded={expandedAttempts.has(att.number)}
                      onToggle={() => handleToggleAttempt(att.number, att.event_seqs)}
                      eventsBySeq={eventsBySeq}
                      isLoadingEvidence={loadingAttemptNums.has(att.number)}
                      evidenceError={errorAttemptNums.has(att.number)}
                      onRetryEvidence={() => loadEvidenceForAttempt(att.number, att.event_seqs)}
                      stopReason={attemptsData?.stop_reason || null}
                    />
                  </React.Fragment>
                );
              })}

              {/* Stop block at the end */}
              {attemptsData?.stop_reason && (
                <div className="py-4 md:pl-[72px] flex items-center gap-3 border-b border-line">
                  <span className="w-[6px] h-[6px] bg-text-2 shrink-0" />
                  <span className="telemetry text-text-2">ESCALATED</span>
                  <span className="text-sm text-text-2">{attemptsData.stop_reason}</span>
                </div>
              )}
            </div>
          </div>
        ) : null}
      </section>

      {/* 4.15 Human resolution panel (section E) */}
      <HumanResolutionPanel
        incidentId={detail.incident_id}
        repository={detail.repository}
        originalStatus={detail.original_status}
        resolution={detail.resolution}
        onResolutionRecorded={handleResolutionRecorded}
        onConflictReload={fetchDetailAndAttempts}
        noteInputRef={noteInputRef}
      />
    </div>
  );
};

