import React, { useState } from 'react';
import type { EscalationAttempt, EventDetail } from '../../types';
import { formatAttemptStatus } from '../../utils/statusMapping';
import { middleTruncate } from '../../utils/diffParser';
import { PatchViewer } from '../live/PatchViewer';
import { ValidationBlock } from '../live/ValidationBlock';

interface AttemptRowProps {
  attempt: EscalationAttempt;
  maxAttempts: number | null;
  isFinalAttempt: boolean;
  isExpanded: boolean;
  onToggle: () => void;
  eventsBySeq: Map<number, EventDetail>;
  isLoadingEvidence: boolean;
  evidenceError: boolean;
  onRetryEvidence: () => void;
  stopReason: string | null;
}

export const AttemptRow: React.FC<AttemptRowProps> = ({
  attempt,
  maxAttempts,
  isFinalAttempt,
  isExpanded,
  onToggle,
  eventsBySeq,
  isLoadingEvidence,
  evidenceError,
  onRetryEvidence,
  stopReason,
}) => {
  const [expandedTextKeys, setExpandedTextKeys] = useState<Record<string, boolean>>({});
  const toggleText = (key: string) =>
    setExpandedTextKeys((prev) => ({ ...prev, [key]: !prev[key] }));

  const numPad = String(attempt.number).padStart(2, '0');
  const indexLabel =
    attempt.label_kind === 'round'
      ? `ROUND ${numPad}`
      : maxAttempts
      ? `ATTEMPT ${numPad} OF ${String(maxAttempts).padStart(2, '0')}`
      : `ATTEMPT ${numPad}`;

  const statusDisplay = formatAttemptStatus(attempt.status);

  const formatTime = (iso: string | null) => {
    if (!iso) return { time: '—', full: '' };
    try {
      const d = new Date(iso);
      return {
        time: d.toLocaleTimeString([], {
          hour12: false,
          hour: '2-digit',
          minute: '2-digit',
          second: '2-digit',
        }),
        full: d.toISOString(),
      };
    } catch {
      return { time: iso, full: iso };
    }
  };

  const ts = formatTime(attempt.timestamp);

  // Gather fetched EventDetails for this attempt's seqs
  const loadedDetails: EventDetail[] = attempt.event_seqs
    .map((seq) => eventsBySeq.get(seq))
    .filter((d): d is EventDetail => Boolean(d));

  // Extract structured sections in exact order (4.11)
  let diagnosisText: string | null = null;
  let patchDiff: string | null = null;
  let patchTruncated = false;
  let patchAppStatus: string | null = null;
  let patchAppError: string | null = null;
  let validationEventDetail: EventDetail | null = null;
  const findings: Array<{
    severity?: string;
    title?: string;
    cwe?: string;
    rule_id?: string;
    file?: string;
    line?: number | string;
  }> = [];
  let targetedSemgrepResult: string | null = null;
  let attackerRetestResult: string | null = null;
  let attackerRetestEvidence: string | null = null;
  let judgeDecisionObj: { decision?: string; rationale?: string } | null = null;
  let reviewerDecisionObj: { decision?: string; reasoning?: string } | null = null;
  let rejectionReason: string | null = null;
  let feedbackNext: string | null = attempt.feedback;
  const logExcerpts: string[] = [];

  for (const ev of loadedDetails) {
    const p = ev.details || {};
    if (p.root_cause && !diagnosisText) diagnosisText = String(p.root_cause);
    if ((p.attacker_analysis || p.exploit_scenario) && !diagnosisText) {
      diagnosisText = String(p.attacker_analysis || p.exploit_scenario);
    }

    if (p.diff || p.patch) {
      patchDiff = String(p.diff || p.patch);
      if (ev.truncated) patchTruncated = true;
    }

    if (ev.event_type === 'patch_applied') {
      patchAppStatus = 'Applied';
    } else if (ev.event_type === 'patch_apply_failed') {
      patchAppStatus = 'Failed';
      patchAppError = ev.error || p.error || ev.summary;
    }

    if (
      p.tests_run !== undefined ||
      p.tests_passed !== undefined ||
      p.validation_requirements !== undefined ||
      p.validated !== undefined
    ) {
      validationEventDetail = ev;
    }

    if (ev.event_type === 'finding_parsed') {
      findings.push({
        severity: p.severity,
        title: ev.title || p.title,
        cwe: p.cwe,
        rule_id: p.rule_id,
        file: p.file || p.file_path,
        line: p.line,
      });
    }

    if (ev.event_type === 'targeted_semgrep_validation') {
      targetedSemgrepResult = ev.status ? `${ev.status}: ${ev.summary}` : ev.summary;
    }

    if (ev.event_type === 'attacker_retest') {
      attackerRetestResult = ev.status || ev.summary;
      if (p.log_excerpt || p.test_output) {
        attackerRetestEvidence = String(p.log_excerpt || p.test_output);
      }
    }

    if (ev.event_type === 'judge_decision') {
      const jd = p.judge_decision;
      if (jd && typeof jd === 'object') {
        judgeDecisionObj = { decision: jd.decision || ev.status || undefined, rationale: jd.rationale };
      } else {
        judgeDecisionObj = { decision: ev.status || undefined, rationale: p.rationale || ev.summary };
      }
    }

    if (ev.event_type === 'reviewer_decision') {
      reviewerDecisionObj = {
        decision: ev.status || undefined,
        reasoning: p.reviewer_reasoning || p.rejection_reason || ev.summary,
      };
    }

    if (p.rejection_reason || p.rejection_rationale) {
      rejectionReason = String(p.rejection_reason || p.rejection_rationale);
    }

    if (p.feedback_for_next_attempt) {
      feedbackNext =
        typeof p.feedback_for_next_attempt === 'string'
          ? p.feedback_for_next_attempt
          : JSON.stringify(p.feedback_for_next_attempt, null, 2);
    }

    if (p.log_excerpt) logExcerpts.push(String(p.log_excerpt));
    if (p.test_output && ev !== validationEventDetail) logExcerpts.push(String(p.test_output));
  }

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onToggle();
    }
  };

  return (
    <div
      className={`relative border-b border-line transition-colors duration-200 ${
        isFinalAttempt ? 'border-l border-l-text' : ''
      } ${isExpanded ? 'bg-surface/40' : 'hover:bg-surface'}`}
    >
      {/* Collapsed Row Button */}
      <div
        role="button"
        tabIndex={0}
        aria-expanded={isExpanded}
        onClick={onToggle}
        onKeyDown={handleKeyDown}
        className="group w-full py-5 pr-4 flex flex-col md:flex-row md:items-center gap-3 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-canvas"
      >
        {/* Left: 72px spine marker + label */}
        <div className="md:w-[160px] shrink-0 flex items-center gap-3 pl-3 md:pl-0">
          <div className="hidden md:flex w-[72px] justify-center relative shrink-0">
            <span
              aria-hidden="true"
              className={`w-[6px] h-[6px] z-10 ${statusDisplay ? statusDisplay.dotClass : 'bg-line-strong'}`}
            />
          </div>
          <span className="font-mono text-[11px] font-medium uppercase tracking-[0.12em] text-text-3">
            {indexLabel}
          </span>
        </div>

        {/* Centre: Candidate pill + Outcome summary */}
        <div className="flex-1 min-w-0 space-y-1.5 pl-3 md:pl-0">
          <div className="flex flex-wrap items-center gap-2">
            {attempt.candidate && (
              <span className="px-2 py-0.5 border border-line-strong rounded-[4px] font-mono text-[11px] text-text-2">
                {attempt.candidate}
              </span>
            )}
            {isFinalAttempt && (
              <span className="px-2 py-0.5 border border-line-strong font-mono text-[11px] text-text-2 uppercase tracking-[0.12em]">
                FINAL ATTEMPT
              </span>
            )}
          </div>
          {attempt.outcome?.summary && (
            <p className="text-[16px] text-text-2 leading-[1.55] line-clamp-2">
              {attempt.outcome.summary}
            </p>
          )}
        </div>

        {/* Right: Status, Timestamp, Arrow */}
        <div className="shrink-0 flex items-center justify-between md:justify-end gap-4 pl-3 md:pl-4">
          {statusDisplay && (
            <span className={`font-mono text-[11px] font-medium uppercase tracking-[0.12em] ${statusDisplay.textClass}`}>
              {statusDisplay.label}
            </span>
          )}
          <time dateTime={ts.full} title={ts.full} className="font-mono text-[11px] text-text-3">
            {ts.time}
          </time>
          <span
            aria-hidden="true"
            className={`text-sm text-text-2 transition-transform duration-200 inline-block ${
              isExpanded ? 'rotate-90' : 'group-hover:translate-x-[3px]'
            }`}
          >
            ↗
          </span>
        </div>
      </div>

      {/* Expanded Details Panel */}
      {isExpanded && (
        <div className="md:pl-[72px] pr-2 md:pr-4 pb-6">
          <div className="bg-surface border border-line p-6 md:p-8 space-y-6 motion-safe:animate-[fadeIn_200ms_cubic-bezier(0.16,1,0.3,1)_forwards]">
            {isLoadingEvidence ? (
              <p className="telemetry text-text-3">Loading attempt evidence...</p>
            ) : evidenceError ? (
              <div className="flex items-center gap-4">
                <span className="text-sm text-signal-red">Evidence could not be loaded.</span>
                <button
                  type="button"
                  onClick={onRetryEvidence}
                  className="telemetry text-text border border-line-strong px-3 py-1 bg-transparent cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
                >
                  Retry
                </button>
              </div>
            ) : (
              <>
                {/* 1. Diagnosis or threat analysis */}
                {diagnosisText && (
                  <div className="space-y-2">
                    <div className="telemetry text-text-3">DIAGNOSIS / THREAT ANALYSIS</div>
                    <div className={`text-[16px] text-text-2 whitespace-pre-wrap leading-[1.55] ${expandedTextKeys['diag'] ? '' : 'line-clamp-6'}`}>
                      {diagnosisText}
                    </div>
                    {diagnosisText.length > 220 && (
                      <button
                        type="button"
                        onClick={() => toggleText('diag')}
                        className="font-mono text-[12px] text-text hover:underline bg-transparent border-none p-0 cursor-pointer"
                      >
                        {expandedTextKeys['diag'] ? 'Show less' : 'Show full text'}
                      </button>
                    )}
                  </div>
                )}

                {/* 2. Patch proposal */}
                {patchDiff && (
                  <div className="pt-4 border-t border-line space-y-2">
                    <div className="telemetry text-text-3">PATCH PROPOSAL</div>
                    <PatchViewer patchDiff={patchDiff} isBackendTruncated={patchTruncated} />
                  </div>
                )}

                {/* 3. Patch application */}
                {patchAppStatus && (
                  <div className="pt-4 border-t border-line space-y-1">
                    <div className="telemetry text-text-3">PATCH APPLICATION</div>
                    <div className="text-[16px] text-text-2">{patchAppStatus}</div>
                    {patchAppError && (
                      <div className="font-mono text-[13px] text-signal-red whitespace-pre-wrap">{patchAppError}</div>
                    )}
                  </div>
                )}

                {/* 4. Unit tests and validation */}
                {validationEventDetail && <ValidationBlock details={validationEventDetail} />}

                {/* 5. Semgrep findings table + targeted validation */}
                {(findings.length > 0 || targetedSemgrepResult) && (
                  <div className="pt-4 border-t border-line space-y-3">
                    <div className="telemetry text-text-3">SEMGREP</div>
                    {findings.length > 0 && (
                      <div className="overflow-x-auto border border-line">
                        <table className="w-full text-left border-collapse">
                          <thead>
                            <tr className="border-b border-line telemetry text-text-3">
                              <th className="py-2 px-3 font-medium">Severity</th>
                              <th className="py-2 px-3 font-medium">Title</th>
                              <th className="py-2 px-3 font-medium">CWE</th>
                              <th className="py-2 px-3 font-medium">Rule ID</th>
                              <th className="py-2 px-3 font-medium">File and line</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-line">
                            {findings.map((f, idx) => {
                              const loc = f.file && f.line ? `${f.file}:${f.line}` : f.file || '';
                              return (
                                <tr key={idx}>
                                  <td className="py-2.5 px-3 font-mono text-[13px] text-text">{f.severity || ''}</td>
                                  <td className="py-2.5 px-3 text-[14px] text-text-2">{f.title || ''}</td>
                                  <td className="py-2.5 px-3 font-mono text-[13px] text-text-2">{f.cwe || ''}</td>
                                  <td className="py-2.5 px-3 font-mono text-[13px] text-text-2">{f.rule_id || ''}</td>
                                  <td className="py-2.5 px-3 font-mono text-[13px] text-text" title={loc}>
                                    {loc ? middleTruncate(loc, 42) : ''}
                                  </td>
                                </tr>
                              );
                            })}
                          </tbody>
                        </table>
                      </div>
                    )}
                    {targetedSemgrepResult && (
                      <p className="text-[15px] text-text-2">{targetedSemgrepResult}</p>
                    )}
                  </div>
                )}

                {/* 6. Attacker retest */}
                {attackerRetestResult && (
                  <div className="pt-4 border-t border-line space-y-2">
                    <div className="telemetry text-text-3">ATTACKER RETEST</div>
                    <p className="text-[16px] text-text-2">{attackerRetestResult}</p>
                    {attackerRetestEvidence && (
                      <div className="bg-canvas border border-line p-3 max-h-[320px] overflow-y-auto">
                        <div className="telemetry text-text-3 mb-1">SANITIZED EXCERPT</div>
                        <pre className="font-mono text-[13px] text-text-2 whitespace-pre-wrap">{attackerRetestEvidence}</pre>
                      </div>
                    )}
                  </div>
                )}

                {/* 7. Judge decision */}
                {judgeDecisionObj && (
                  <div className="pt-4 border-t border-line space-y-2">
                    <div className="telemetry text-text-3">JUDGE DECISION</div>
                    {judgeDecisionObj.decision && (
                      <div className="font-mono text-[13px] text-text uppercase">{judgeDecisionObj.decision}</div>
                    )}
                    {judgeDecisionObj.rationale && (
                      <>
                        <div className={`text-[16px] text-text-2 whitespace-pre-wrap leading-[1.55] ${expandedTextKeys['judge'] ? '' : 'line-clamp-6'}`}>
                          {judgeDecisionObj.rationale}
                        </div>
                        {judgeDecisionObj.rationale.length > 220 && (
                          <button
                            type="button"
                            onClick={() => toggleText('judge')}
                            className="font-mono text-[12px] text-text hover:underline bg-transparent border-none p-0 cursor-pointer"
                          >
                            {expandedTextKeys['judge'] ? 'Show less' : 'Show full text'}
                          </button>
                        )}
                      </>
                    )}
                  </div>
                )}

                {/* 8. Reviewer decision */}
                {reviewerDecisionObj && (
                  <div className="pt-4 border-t border-line space-y-1">
                    <div className="telemetry text-text-3">REVIEWER DECISION</div>
                    {reviewerDecisionObj.decision && (
                      <div className="font-mono text-[13px] text-text uppercase">{reviewerDecisionObj.decision}</div>
                    )}
                    {reviewerDecisionObj.reasoning && (
                      <p className="text-[16px] text-text-2 whitespace-pre-wrap">{reviewerDecisionObj.reasoning}</p>
                    )}
                  </div>
                )}

                {/* 9. Rejection reason & Feedback for next attempt */}
                {(rejectionReason || feedbackNext) && (
                  <div className="pt-4 border-t border-line space-y-3">
                    {rejectionReason && (
                      <div className="space-y-1">
                        <div className="telemetry text-text-3">REJECTION REASON</div>
                        <p className="text-[16px] text-text-2 whitespace-pre-wrap">{rejectionReason}</p>
                      </div>
                    )}
                    {feedbackNext && (
                      <div className="space-y-1">
                        <div className="telemetry text-text-3">FEEDBACK FOR NEXT ATTEMPT</div>
                        <p className="text-[16px] text-text-2 whitespace-pre-wrap">{feedbackNext}</p>
                      </div>
                    )}
                  </div>
                )}

                {/* 10. Attempt outcome */}
                {(attempt.outcome?.label || attempt.outcome?.summary) && (
                  <div className="pt-4 border-t border-line space-y-1">
                    <div className="telemetry text-text-3">ATTEMPT OUTCOME</div>
                    <p className="text-[16px] text-text-2">
                      {[attempt.outcome.label, attempt.outcome.summary].filter(Boolean).join(' — ')}
                    </p>
                  </div>
                )}

                {/* 11. Stop reason (final attempt only) */}
                {isFinalAttempt && stopReason && (
                  <div className="pt-4 border-t border-line space-y-1">
                    <div className="telemetry text-text-3">STOP REASON</div>
                    <p className="text-[16px] text-text-2">{stopReason}</p>
                  </div>
                )}

                {/* 12. Test output & logs */}
                {logExcerpts.length > 0 && (
                  <div className="pt-4 border-t border-line space-y-2">
                    <div className="telemetry text-text-3">SANITIZED EXCERPT</div>
                    <div className="bg-canvas border border-line p-3 max-h-[320px] overflow-y-auto">
                      <pre className="font-mono text-[13px] text-text-2 whitespace-pre-wrap leading-relaxed">
                        {logExcerpts.join('\n\n')}
                      </pre>
                    </div>
                  </div>
                )}
              </>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

