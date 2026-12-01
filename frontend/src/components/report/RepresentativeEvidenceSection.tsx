import React, { useState } from 'react';
import { api } from '../../api/client';
import type { EventDetail, ReportIncidentItem } from '../../types';
import { formatReportOutcome } from '../../utils/statusMapping';
import { middleTruncate } from '../../utils/diffParser';
import { PatchViewer } from '../live/PatchViewer';
import { ValidationBlock } from '../live/ValidationBlock';

interface RepresentativeEvidenceSectionProps {
  selectedIncidents: ReportIncidentItem[];
  onRemoveEvidence: (id: string) => void;
  onNavigateToRun: (runId: string) => void;
  onNavigateToEscalation: (incidentId: string) => void;
}

export const RepresentativeEvidenceSection: React.FC<RepresentativeEvidenceSectionProps> = ({
  selectedIncidents,
  onRemoveEvidence,
  onNavigateToRun,
  onNavigateToEscalation,
}) => {
  const [expandedIds, setExpandedIds] = useState<Set<string>>(new Set());
  const [eventCache, setEventCache] = useState<Map<string, EventDetail[]>>(new Map());
  const [loadingIds, setLoadingIds] = useState<Set<string>>(new Set());
  const [errorIds, setErrorIds] = useState<Set<string>>(new Set());

  const loadOperationalEvidence = async (item: ReportIncidentItem) => {
    if (!item.run_id || !item.event_seqs || item.event_seqs.length === 0) return;
    if (eventCache.has(item.id)) return;

    setLoadingIds((prev) => new Set(prev).add(item.id));
    setErrorIds((prev) => {
      const next = new Set(prev);
      next.delete(item.id);
      return next;
    });

    try {
      const details = await Promise.all(
        item.event_seqs.map((seq) => api.getEventDetail(item.run_id!, seq))
      );
      setEventCache((prev) => new Map(prev).set(item.id, details));
    } catch {
      setErrorIds((prev) => new Set(prev).add(item.id));
    } finally {
      setLoadingIds((prev) => {
        const next = new Set(prev);
        next.delete(item.id);
        return next;
      });
    }
  };

  const toggleExpand = (item: ReportIncidentItem) => {
    if (expandedIds.has(item.id)) {
      setExpandedIds((prev) => {
        const next = new Set(prev);
        next.delete(item.id);
        return next;
      });
    } else {
      setExpandedIds((prev) => new Set(prev).add(item.id));
      if (item.run_id && item.event_seqs && item.event_seqs.length > 0) {
        loadOperationalEvidence(item);
      }
    }
  };

  return (
    <section aria-label="Representative evidence" className="max-w-[960px] space-y-4">
      <div className="telemetry text-text-3">REPRESENTATIVE EVIDENCE</div>

      {selectedIncidents.length === 0 ? (
        <div className="border border-line bg-surface p-6 text-[16px] text-text-2">
          No evidence selected. Use Show evidence in the scenario results.
        </div>
      ) : (
        <div className="border-y border-line divide-y divide-line">
          {selectedIncidents.map((item) => {
            const isExpanded = expandedIds.has(item.id);
            const outcomeDisp = formatReportOutcome(item.outcome_classification);
            const benchmarkAttempts = item.benchmark_attempts || [];
            const operationalEvents = eventCache.get(item.id) || [];
            const isLoading = loadingIds.has(item.id);
            const hasError = errorIds.has(item.id);

            const tsDisplay = item.timestamp
              ? (() => {
                  try {
                    const d = new Date(item.timestamp);
                    return {
                      date: d.toLocaleDateString([], { month: 'short', day: '2-digit' }),
                      time: d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit' }),
                    };
                  } catch {
                    return { date: item.timestamp, time: '' };
                  }
                })()
              : { date: '—', time: '' };

            return (
              <div key={item.id} className="transition-colors duration-200">
                <div className="group py-5 flex flex-col md:flex-row md:items-start gap-4 hover:bg-surface px-2">
                  {/* Left: 96px date/time */}
                  <div className="md:w-[96px] shrink-0 font-mono text-[11px] text-text-3">
                    <div>{tsDisplay.date}</div>
                    <div>{tsDisplay.time}</div>
                  </div>

                  {/* Centre: ID, Repository/Name, Summary */}
                  <div className="flex-1 min-w-0 space-y-1">
                    <div className="font-mono text-[13px] text-text-2" title={item.id}>
                      {middleTruncate(item.id, 36)}
                    </div>
                    <div className="text-[18px] font-medium text-text">{item.name}</div>
                    <p className="text-[16px] text-text-2 line-clamp-2">{item.summary}</p>

                    <div className="flex flex-wrap items-center gap-4 pt-1">
                      <button
                        type="button"
                        aria-expanded={isExpanded}
                        onClick={() => toggleExpand(item)}
                        className="font-mono text-[12px] text-text hover:underline bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
                      >
                        {isExpanded ? 'Hide evidence' : 'Inspect evidence'} {isExpanded ? '↓' : '↗'}
                      </button>

                      {item.run_id && (
                        <button
                          type="button"
                          onClick={() => onNavigateToRun(item.run_id!)}
                          className="font-mono text-[12px] text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer"
                        >
                          Live execution ↗
                        </button>
                      )}

                      {item.escalation_status === 'escalated' && item.run_id && (
                        <button
                          type="button"
                          onClick={() => onNavigateToEscalation(item.run_id!)}
                          className="font-mono text-[12px] text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer"
                        >
                          Open escalation ↗
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={() => onRemoveEvidence(item.id)}
                        className="font-mono text-[12px] text-text-3 hover:text-text bg-transparent border-none p-0 cursor-pointer"
                      >
                        Remove
                      </button>
                    </div>
                  </div>

                  {/* Right: Outcome, Attempts, Suite Pill */}
                  <div className="shrink-0 flex md:flex-col items-center md:items-end gap-2">
                    <span className={`font-mono text-[11px] uppercase ${outcomeDisp.textClass}`}>
                      {outcomeDisp.label}
                    </span>
                    <span className="font-mono text-[11px] text-text-2">
                      ATTEMPTS {String(item.attempts_executed).padStart(2, '0')}
                    </span>
                    <span className="px-2 py-0.5 border border-line-strong rounded-[4px] font-mono text-[11px] text-text-2 uppercase">
                      {item.suite}
                    </span>
                  </div>
                </div>

                {/* Expanded evidence */}
                {isExpanded && (
                  <div className="bg-surface border border-line p-6 md:p-8 mb-4 space-y-6 motion-safe:animate-[fadeIn_200ms_cubic-bezier(0.16,1,0.3,1)_forwards]">
                    {isLoading ? (
                      <p className="telemetry text-text-3">Loading evidence...</p>
                    ) : hasError ? (
                      <div className="flex items-center gap-4">
                        <span className="text-sm text-signal-red">Evidence could not be loaded.</span>
                        <button
                          type="button"
                          onClick={() => loadOperationalEvidence(item)}
                          className="telemetry text-text border border-line-strong px-3 py-1 bg-transparent cursor-pointer"
                        >
                          Retry
                        </button>
                      </div>
                    ) : benchmarkAttempts.length > 0 ? (
                      benchmarkAttempts.map((att, idx) => (
                        <div key={idx} className="space-y-4 pt-4 first:pt-0 border-t first:border-t-0 border-line">
                          <div className="flex items-center justify-between">
                            <span className="telemetry text-text-3">
                              ATTEMPT {String(att.attempt_number).padStart(2, '0')}
                            </span>
                            <span className="font-mono text-[12px] text-text-2 uppercase">
                              {att.outcome}
                            </span>
                          </div>
                          {att.failure_reason && (
                            <p className="text-[15px] text-text-2">{att.failure_reason}</p>
                          )}
                          {att.patch_diff && <PatchViewer patchDiff={att.patch_diff} />}
                          <ValidationBlock
                            details={{
                              seq: att.attempt_number,
                              event_id: att.attempt_id,
                              run_id: item.id,
                              created_at: att.end_time || null,
                              event_type: 'validation',
                              stage: 'verification',
                              agent: att.selected_defender || null,
                              attempt: att.attempt_number,
                              round: null,
                              status: att.outcome,
                              title: 'Validation evidence',
                              summary: '',
                              has_details: true,
                              truncated: false,
                              error: null,
                              details: {
                                tests_run: att.tests_collected,
                                tests_passed: att.tests_passed_count,
                                tests_failed: att.tests_passed ? 0 : Math.max(0, att.tests_collected - att.tests_passed_count),
                                validated: att.outcome === 'success',
                                validation_reason: att.failure_reason || undefined,
                                test_output: att.test_output,
                              },
                            }}
                          />
                        </div>
                      ))
                    ) : operationalEvents.length > 0 ? (
                      operationalEvents
                        .filter((ev) => ev.details && (ev.details.diff || ev.details.patch || ev.details.test_output || ev.details.validated !== undefined))
                        .map((ev) => (
                          <div key={ev.seq} className="space-y-3 pt-4 first:pt-0 border-t first:border-t-0 border-line">
                            <div className="telemetry text-text-3">
                              SEQ {String(ev.seq).padStart(3, '0')} · {ev.title}
                            </div>
                            {(ev.details?.diff || ev.details?.patch) && (
                              <PatchViewer patchDiff={ev.details.diff || ev.details.patch} isBackendTruncated={ev.truncated} />
                            )}
                            <ValidationBlock details={ev} />
                          </div>
                        ))
                    ) : (
                      <p className="text-[15px] text-text-2">No detailed patch or validation artifacts recorded.</p>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </section>
  );
};

