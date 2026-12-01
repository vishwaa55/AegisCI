import React, { useEffect, useState } from 'react';
import { api } from '../../api/client';
import type { RunDetailResponse } from '../../types';
import { parseUnifiedDiff } from '../../utils/diffParser';

interface OutcomePanelProps {
  run: RunDetailResponse;
  runId?: string;
  totalEvents: number;
  onBackToStart: () => void;
}

export const OutcomePanel: React.FC<OutcomePanelProps> = ({
  run,
  runId,
  totalEvents,
  onBackToStart,
}) => {
  const [isPrHovered, setIsPrHovered] = useState(false);
  const [report, setReport] = useState<any | null>(null);
  const [prUrl, setPrUrl] = useState<string | null>(run.pr_url || null);
  const [prCreating, setPrCreating] = useState<boolean>(false);
  const [prError, setPrError] = useState<string | null>(null);

  useEffect(() => {
    setPrUrl(run.pr_url || null);
  }, [run.pr_url]);

  useEffect(() => {
    if (!runId || !run.is_terminal) return;
    let cancelled = false;
    api
      .getRunReport(runId)
      .then((data) => {
        if (!cancelled) {
          setReport(data);
          if (data?.pull_request?.pr_url) {
            setPrUrl(data.pull_request.pr_url);
          }
        }
      })
      .catch(() => {
        // Non-fatal if report endpoint unavailable
      });
    return () => {
      cancelled = true;
    };
  }, [runId, run.is_terminal]);

  const handleCreatePr = async () => {
    if (!runId || prCreating) return;
    setPrCreating(true);
    setPrError(null);
    try {
      const res = await api.createPullRequest(runId);
      if (res.pr_url) {
        setPrUrl(res.pr_url);
      }
      try {
        const refreshed = await api.getRunReport(runId);
        setReport(refreshed);
      } catch {
        // Non-fatal
      }
    } catch (err: any) {
      setPrError(err?.message || 'Could not create pull request.');
    } finally {
      setPrCreating(false);
    }
  };

  const isEscalated =
    (run.status || '').toLowerCase() === 'escalated' ||
    (run.status || '').toLowerCase() === 'security_escalated' ||
    (run.outcome?.label || '').toLowerCase() === 'escalated';

  const outcomeLabel = run.outcome?.label || run.status || 'Finished';
  const outcomeSummary = run.outcome?.summary || '';
  const formattedEvents = `${String(totalEvents).padStart(2, '0')} / ${String(
    totalEvents
  ).padStart(2, '0')}`;

  const getMarkerColor = (): string => {
    const s = (run.status || '').toLowerCase();
    const l = (run.outcome?.label || '').toLowerCase();
    if (s === 'completed' || s === 'success' || s === 'clean_scan' || l.includes('completed') || l.includes('clean')) {
      return 'bg-[#22C55E]';
    }
    if (s === 'failed' || s === 'error' || l.includes('failed')) {
      return 'bg-[#EF4444]';
    }
    return 'bg-[#A3A3A3]';
  };

  const parsedFiles = report?.patch_diff ? parseUnifiedDiff(report.patch_diff) : [];

  const bracketColor = isPrHovered ? 'border-white' : 'border-[#525252]';
  const bracketOffsetTL = isPrHovered ? '-top-1 -left-1' : 'top-0 left-0';
  const bracketOffsetTR = isPrHovered ? '-top-1 -right-1' : 'top-0 right-0';
  const bracketOffsetBL = isPrHovered ? '-bottom-1 -left-1' : 'bottom-0 left-0';
  const bracketOffsetBR = isPrHovered ? '-bottom-1 -right-1' : 'bottom-0 right-0';

  return (
    <div className="relative p-8 bg-[#080808] border border-[#1F1F1F] mt-12 transition-all duration-300 space-y-6">
      <span aria-hidden="true" className={`absolute w-3 h-3 border-t-2 border-l-2 ${bracketColor} ${bracketOffsetTL} transition-all duration-300 pointer-events-none`} />
      <span aria-hidden="true" className={`absolute w-3 h-3 border-t-2 border-r-2 ${bracketColor} ${bracketOffsetTR} transition-all duration-300 pointer-events-none`} />
      <span aria-hidden="true" className={`absolute w-3 h-3 border-b-2 border-l-2 ${bracketColor} ${bracketOffsetBL} transition-all duration-300 pointer-events-none`} />
      <span aria-hidden="true" className={`absolute w-3 h-3 border-b-2 border-r-2 ${bracketColor} ${bracketOffsetBR} transition-all duration-300 pointer-events-none`} />

      <div>
        <div className="flex items-center gap-2 mb-4">
          <span className={`w-1.5 h-1.5 ${getMarkerColor()} shrink-0`} />
          <span className="text-xs font-mono text-[#737373] uppercase tracking-wider">
            END OF STREAM · {formattedEvents}
          </span>
        </div>

        <div className="space-y-2">
          <h2 className="text-2xl md:text-3xl font-light text-[#E5E5E5] tracking-tight">
            {outcomeLabel}
          </h2>
          {outcomeSummary && (
            <p className="text-base text-[#A3A3A3] max-w-3xl leading-relaxed select-text">
              {outcomeSummary}
            </p>
          )}
        </div>
      </div>

      {/* Remediation & Validation Summary */}
      {report && (
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-4 border-t border-[#1F1F1F] text-xs font-mono">
          <div>
            <div className="text-[#737373] uppercase">Remediation Branch</div>
            <div className="text-[#E5E5E5] mt-1 truncate" title={report.remediation_branch}>
              {report.remediation_branch || '—'}
            </div>
          </div>
          <div>
            <div className="text-[#737373] uppercase">Test Suite</div>
            <div className="text-[#E5E5E5] mt-1 uppercase">{report.validation?.existing_test_suite || 'not_run'}</div>
          </div>
          <div>
            <div className="text-[#737373] uppercase">Security Check</div>
            <div className="text-[#E5E5E5] mt-1 uppercase">{report.validation?.security_validation || 'not_run'}</div>
          </div>
          <div>
            <div className="text-[#737373] uppercase">Attacker Retest</div>
            <div className="text-[#E5E5E5] mt-1 uppercase">{report.validation?.attacker_retest || 'not_run'}</div>
          </div>
        </div>
      )}

      {/* Baseline Comparison Summary */}
      {report?.baseline_validation && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 pt-4 border-t border-[#1F1F1F] text-xs font-mono">
          <div className="md:col-span-2">
            <div className="text-[#737373] uppercase">Validation Level</div>
            <div className="text-[#E5E5E5] mt-1">{report.baseline_validation.validation_level}</div>
          </div>
          {report.baseline_validation.baseline_summary && (
            <div>
              <div className="text-[#737373] uppercase">Pre-Existing Failures</div>
              <div className="text-[#E5E5E5] mt-1">
                {report.baseline_validation.pre_existing_failures?.length ?? 0} (Baseline: {report.baseline_validation.baseline_summary.passed}/{report.baseline_validation.baseline_summary.collected} passed)
              </div>
            </div>
          )}
          {report.baseline_validation.candidate_summary && (
            <div>
              <div className="text-[#737373] uppercase">New Regressions</div>
              <div className="text-[#E5E5E5] mt-1">
                {report.baseline_validation.new_regressions?.length ?? 0}
              </div>
            </div>
          )}
        </div>
      )}

      {/* Code Changes (Before / After from persisted unified diff) */}
      {parsedFiles.length > 0 && (
        <div className="space-y-4 pt-4 border-t border-[#1F1F1F]">
          <div className="text-xs font-mono text-[#737373] uppercase tracking-wider">
            Code Changes ({parsedFiles.length} file{parsedFiles.length === 1 ? '' : 's'})
          </div>
          {parsedFiles.map((file, idx) => {
            const beforeLines = file.lines.filter((l) => l.type === 'context' || l.type === 'del');
            const afterLines = file.lines.filter((l) => l.type === 'context' || l.type === 'add');
            return (
              <div key={`${file.path}-${idx}`} className="border border-[#1F1F1F] bg-[#050505]">
                <div className="px-4 py-2 border-b border-[#1F1F1F] flex items-center justify-between text-xs font-mono">
                  <span className="text-[#E5E5E5]">{file.path}</span>
                  <span className="text-[#737373]">
                    <span className="text-[#22C55E]">+{file.additions}</span>{' '}
                    <span className="text-[#EF4444]">-{file.deletions}</span>
                  </span>
                </div>
                <div className="grid grid-cols-1 md:grid-cols-2 divide-y md:divide-y-0 md:divide-x divide-[#1F1F1F] text-xs font-mono overflow-x-auto">
                  <div className="p-3 space-y-0.5">
                    <div className="text-[#737373] uppercase mb-1">Before</div>
                    {beforeLines.map((l, i) => (
                      <div key={i} className={l.type === 'del' ? 'text-[#EF4444]' : 'text-[#A3A3A3]'}>
                        {l.type === 'del' ? '- ' : '  '}{l.text}
                      </div>
                    ))}
                  </div>
                  <div className="p-3 space-y-0.5">
                    <div className="text-[#737373] uppercase mb-1">After</div>
                    {afterLines.map((l, i) => (
                      <div key={i} className={l.type === 'add' ? 'text-[#22C55E]' : 'text-[#A3A3A3]'}>
                        {l.type === 'add' ? '+ ' : '  '}{l.text}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      )}

      {prUrl && (
        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 pt-4 border-t border-[#1F1F1F] text-xs font-mono">
          <div>
            <div className="text-[#737373] uppercase">PR Number</div>
            <div className="text-[#E5E5E5] mt-1">
              {report?.pull_request?.pr_number ? `#${report.pull_request.pr_number}` : 'Draft PR'}
            </div>
          </div>
          <div>
            <div className="text-[#737373] uppercase">PR Status</div>
            <div className="text-[#22C55E] mt-1 uppercase">
              {report?.pull_request?.pr_status || 'created'}
            </div>
          </div>
          <div>
            <div className="text-[#737373] uppercase">Source → Target</div>
            <div className="text-[#E5E5E5] mt-1 truncate" title={`${report?.remediation_branch || ''} -> ${report?.base_branch || 'main'}`}>
              {report?.remediation_branch || '—'} → {report?.base_branch || 'main'}
            </div>
          </div>
          <div>
            <div className="text-[#737373] uppercase">PR URL</div>
            <div className="text-[#E5E5E5] mt-1 truncate" title={prUrl}>
              {prUrl}
            </div>
          </div>
        </div>
      )}

      {prError && (
        <p className="text-xs font-mono text-[#EF4444]">{prError}</p>
      )}

      {/* Actions */}
      <div className="flex flex-wrap items-center gap-6 pt-4 border-t border-[#1F1F1F]">
        {prUrl ? (
          <a
            href={prUrl}
            target="_blank"
            rel="noopener noreferrer"
            onMouseEnter={() => setIsPrHovered(true)}
            onMouseLeave={() => setIsPrHovered(false)}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#E5E5E5] text-[#050505] rounded-full text-xs font-mono uppercase tracking-wider hover:bg-white transition-colors"
          >
            <span>Open pull request</span>
            <span aria-hidden="true">↗</span>
          </a>
        ) : report?.pull_request?.can_create ? (
          <button
            type="button"
            onClick={handleCreatePr}
            disabled={prCreating}
            onMouseEnter={() => setIsPrHovered(true)}
            onMouseLeave={() => setIsPrHovered(false)}
            className="inline-flex items-center gap-1.5 px-4 py-2 bg-[#E5E5E5] text-[#050505] rounded-full text-xs font-mono uppercase tracking-wider hover:bg-white transition-colors cursor-pointer disabled:opacity-50"
          >
            <span>{prCreating ? 'Creating pull request...' : 'Create pull request'}</span>
          </button>
        ) : null}

        {isEscalated && runId && (
          <a
            href={`/escalations?incident=${encodeURIComponent(runId)}`}
            className="inline-flex items-center gap-1.5 text-sm font-mono text-[#E5E5E5] hover:text-white transition-colors duration-150 focus:outline-none focus:ring-2 focus:ring-[#3B82F6] focus:ring-offset-2 focus:ring-offset-[#080808]"
          >
            <span>Open escalation</span>
            <span aria-hidden="true">↗</span>
          </a>
        )}

        <button
          type="button"
          onClick={onBackToStart}
          className="text-sm font-mono text-[#A3A3A3] hover:text-[#E5E5E5] transition-colors duration-150 focus:outline-none focus:ring-2 focus:ring-[#3B82F6] focus:ring-offset-2 focus:ring-offset-[#080808]"
        >
          ← Back to Start
        </button>
      </div>
    </div>
  );
};
