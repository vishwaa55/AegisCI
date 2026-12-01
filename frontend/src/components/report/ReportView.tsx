import React, { useEffect, useState, useCallback, useRef } from 'react';
import { api } from '../../api/client';
import type {
  ReportEvaluationOption,
  ReportEvaluationResponse,
  ReportIncidentItem,
} from '../../types';
import { MetricSummarySection } from './MetricSummarySection';
import { ScenarioResultsTable } from './ScenarioResultsTable';
import { RetryConvergenceChart } from './RetryConvergenceChart';
import { RepresentativeEvidenceSection } from './RepresentativeEvidenceSection';
import { ExportPanel } from './ExportPanel';

interface ReportViewProps {
  onNavigateToRun: (runId: string) => void;
  onNavigateToEscalation: (incidentId: string) => void;
  onUpdateFooterState?: (state: {
    lastUpdatedTime: string | null;
    onRefresh: () => void;
  }) => void;
}

const VALID_ELIGIBILITY = new Set(['all', 'eligible', 'excluded']);
const VALID_TYPE = new Set(['all', 'functional', 'security']);
const VALID_ESC = new Set(['all', 'escalated', 'not_escalated']);
const VALID_SORT = new Set(['scenario', 'attempts', 'outcome']);
const VALID_DIR = new Set(['asc', 'desc']);

export function parseReportQuery(search: string) {
  const p = new URLSearchParams(search);
  const evaluation = p.get('evaluation') || '';
  const eligibility = VALID_ELIGIBILITY.has(p.get('eligibility') || '') ? p.get('eligibility')! : 'all';
  const type = VALID_TYPE.has(p.get('type') || '') ? p.get('type')! : 'all';
  const outcome = p.get('outcome') || 'all';
  const escalation = VALID_ESC.has(p.get('escalation') || '') ? p.get('escalation')! : 'all';
  const sort = VALID_SORT.has(p.get('sort') || '') ? p.get('sort')! : 'scenario';
  const dir = VALID_DIR.has(p.get('dir') || '') ? p.get('dir')! : 'asc';
  const evidenceRaw = p.get('evidence') || '';
  const evidenceIds = evidenceRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);

  return { evaluation, eligibility, type, outcome, escalation, sort, dir, evidenceIds };
}

export const ReportView: React.FC<ReportViewProps> = ({
  onNavigateToRun,
  onNavigateToEscalation,
  onUpdateFooterState,
}) => {
  const initQ = parseReportQuery(window.location.search);

  const [evaluations, setEvaluations] = useState<ReportEvaluationOption[]>([]);
  const [evalsLoaded, setEvalsLoaded] = useState<boolean>(false);
  const [selectedEvalId, setSelectedEvalId] = useState<string>(initQ.evaluation);

  const [eligibility, setEligibility] = useState<string>(initQ.eligibility);
  const [typeFilter, setTypeFilter] = useState<string>(initQ.type);
  const [outcomeFilter, setOutcomeFilter] = useState<string>(initQ.outcome);
  const [escalationFilter, setEscalationFilter] = useState<string>(initQ.escalation);
  const [sortCol, setSortCol] = useState<string>(initQ.sort);
  const [sortDir, setSortDir] = useState<string>(initQ.dir);
  const [evidenceIds, setEvidenceIds] = useState<string[]>(initQ.evidenceIds);

  const [report, setReport] = useState<ReportEvaluationResponse | null>(null);
  const [incidentsMap, setIncidentsMap] = useState<Map<string, ReportIncidentItem>>(new Map());
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [errorStatus, setErrorStatus] = useState<number | null>(null);
  const [loadError, setLoadError] = useState<boolean>(false);
  const [lastUpdatedTime, setLastUpdatedTime] = useState<string | null>(null);

  const abortRef = useRef<AbortController | null>(null);

  const formatNow = () =>
    new Date().toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

  const syncQueryToUrl = useCallback(
    (next: {
      evaluation: string;
      eligibility: string;
      type: string;
      outcome: string;
      escalation: string;
      sort: string;
      dir: string;
      evidenceIds: string[];
    }) => {
      const url = new URL(window.location.href);
      url.search = '';
      if (next.evaluation) url.searchParams.set('evaluation', next.evaluation);
      if (next.eligibility !== 'all') url.searchParams.set('eligibility', next.eligibility);
      if (next.type !== 'all') url.searchParams.set('type', next.type);
      if (next.outcome !== 'all') url.searchParams.set('outcome', next.outcome);
      if (next.escalation !== 'all') url.searchParams.set('escalation', next.escalation);
      if (next.sort !== 'scenario') url.searchParams.set('sort', next.sort);
      if (next.dir !== 'asc') url.searchParams.set('dir', next.dir);
      if (next.evidenceIds.length > 0) url.searchParams.set('evidence', next.evidenceIds.join(','));
      window.history.replaceState({}, '', url.toString());
    },
    []
  );

  // Load evaluation list on mount
  const loadEvaluationsList = useCallback(async () => {
    try {
      const resp = await api.getReportEvaluations();
      const list = resp.evaluations || [];
      setEvaluations(list);
      setEvalsLoaded(true);

      if (!selectedEvalId && list.length > 0) {
        const opEval = list.find((e) => e.evaluation_id === 'operational_runs');
        const defaultId = opEval ? opEval.evaluation_id : list[0].evaluation_id;
        setSelectedEvalId(defaultId);
        syncQueryToUrl({
          evaluation: defaultId,
          eligibility,
          type: typeFilter,
          outcome: outcomeFilter,
          escalation: escalationFilter,
          sort: sortCol,
          dir: sortDir,
          evidenceIds,
        });
      } else if (list.length === 0) {
        setIsLoading(false);
      }
    } catch {
      setEvalsLoaded(true);
      setLoadError(true);
      setIsLoading(false);
    }
  }, [selectedEvalId]);

  useEffect(() => {
    loadEvaluationsList();
  }, []);

  const fetchReportData = useCallback(
    async (isManualRefresh: boolean = false) => {
      if (!selectedEvalId) return;

      if (abortRef.current) abortRef.current.abort();
      abortRef.current = new AbortController();

      if (isManualRefresh) setIsRefreshing(true);
      else setIsLoading(true);
      setErrorStatus(null);
      setLoadError(false);

      try {
        const data = await api.getReportEvaluation(
          selectedEvalId,
          {
            eligibility,
            type: typeFilter,
            outcome: outcomeFilter,
            escalation: escalationFilter,
            sort: sortCol,
            dir: sortDir,
          },
          abortRef.current.signal
        );
        setReport(data);

        // Store scenario results in a Map keyed by ID
        setIncidentsMap((prev) => {
          const next = new Map(prev);
          for (const item of data.incidents) {
            next.set(item.id, item);
          }
          for (const item of data.representative_evidence) {
            if (!next.has(item.id)) next.set(item.id, item);
          }
          return next;
        });

        setLastUpdatedTime(formatNow());
      } catch (err: any) {
        if (err.name === 'AbortError') return;
        if (err.status === 422 || err.status === 404) {
          setErrorStatus(err.status);
        } else {
          setLoadError(true);
        }
      } finally {
        setIsLoading(false);
        setIsRefreshing(false);
      }
    },
    [selectedEvalId, eligibility, typeFilter, outcomeFilter, escalationFilter, sortCol, sortDir]
  );

  useEffect(() => {
    if (selectedEvalId) {
      fetchReportData(false);
    }
    return () => {
      if (abortRef.current) abortRef.current.abort();
    };
  }, [fetchReportData, selectedEvalId]);

  useEffect(() => {
    if (onUpdateFooterState) {
      onUpdateFooterState({
        lastUpdatedTime,
        onRefresh: () => fetchReportData(true),
      });
    }
  }, [lastUpdatedTime, fetchReportData, onUpdateFooterState]);

  const handleSelectEvaluation = (nextId: string) => {
    setSelectedEvalId(nextId);
    setEligibility('all');
    setTypeFilter('all');
    setOutcomeFilter('all');
    setEscalationFilter('all');
    setSortCol('scenario');
    setSortDir('asc');
    setEvidenceIds([]);
    setIncidentsMap(new Map());
    syncQueryToUrl({
      evaluation: nextId,
      eligibility: 'all',
      type: 'all',
      outcome: 'all',
      escalation: 'all',
      sort: 'scenario',
      dir: 'asc',
      evidenceIds: [],
    });
  };

  const handleClearSelection = () => {
    const fallback = evaluations[0]?.evaluation_id || '';
    handleSelectEvaluation(fallback);
  };

  const handleFilterChange = (patch: Record<string, string>) => {
    const nextElig = patch.eligibility ?? eligibility;
    const nextType = patch.type ?? typeFilter;
    const nextOut = patch.outcome ?? outcomeFilter;
    const nextEsc = patch.escalation ?? escalationFilter;
    setEligibility(nextElig);
    setTypeFilter(nextType);
    setOutcomeFilter(nextOut);
    setEscalationFilter(nextEsc);
    syncQueryToUrl({
      evaluation: selectedEvalId,
      eligibility: nextElig,
      type: nextType,
      outcome: nextOut,
      escalation: nextEsc,
      sort: sortCol,
      dir: sortDir,
      evidenceIds,
    });
  };

  const handleSortChange = (col: string) => {
    const nextDir = sortCol === col ? (sortDir === 'asc' ? 'desc' : 'asc') : 'asc';
    setSortCol(col);
    setSortDir(nextDir);
    syncQueryToUrl({
      evaluation: selectedEvalId,
      eligibility,
      type: typeFilter,
      outcome: outcomeFilter,
      escalation: escalationFilter,
      sort: col,
      dir: nextDir,
      evidenceIds,
    });
  };

  const handleClearFilters = () => {
    handleFilterChange({
      eligibility: 'all',
      type: 'all',
      outcome: 'all',
      escalation: 'all',
    });
  };

  const handleToggleEvidence = (id: string) => {
    const next = evidenceIds.includes(id)
      ? evidenceIds.filter((x) => x !== id)
      : [...evidenceIds, id];
    setEvidenceIds(next);
    syncQueryToUrl({
      evaluation: selectedEvalId,
      eligibility,
      type: typeFilter,
      outcome: outcomeFilter,
      escalation: escalationFilter,
      sort: sortCol,
      dir: sortDir,
      evidenceIds: next,
    });
  };

  const selectedEvidenceItems: ReportIncidentItem[] = evidenceIds
    .map((id) => incidentsMap.get(id))
    .filter((item): item is ReportIncidentItem => Boolean(item));

  const renderBreakdownBlock = (title: string, b: ReportEvaluationResponse['breakdown']['functional']) => (
    <div className="space-y-3">
      <div className="telemetry text-text-3">{title}</div>
      {b.scenarios === 0 ? (
        <div className="border-y border-line py-6 text-[16px] text-text-2">
          No {title.toLowerCase()} scenarios in this evaluation.
        </div>
      ) : (
        <div className="space-y-3">
          <div className="border-y border-line grid grid-cols-2 sm:grid-cols-4 divide-y sm:divide-y-0 sm:divide-x divide-line">
            <div className="p-4">
              <div className="telemetry text-text-3">Scenarios</div>
              <div className="text-[15px] text-text mt-1">{b.scenarios}</div>
              <div className="font-mono text-[13px] text-text-2">{b.eligible} eligible</div>
            </div>
            <div className="p-4">
              <div className="telemetry text-text-3">Autonomous success</div>
              <div className="text-[15px] text-text mt-1">{b.autonomous_success}</div>
              <div className="font-mono text-[13px] text-text-2">{b.autonomous_success_display}</div>
            </div>
            <div className="p-4">
              <div className="telemetry text-text-3">First attempt</div>
              <div className="text-[15px] text-text mt-1">{b.first_attempt}</div>
              <div className="font-mono text-[13px] text-text-2">{b.first_attempt_display}</div>
            </div>
            <div className="p-4">
              <div className="telemetry text-text-3">Retry recovery</div>
              <div className="text-[15px] text-text mt-1">{b.retry_recovery}</div>
              <div className="font-mono text-[13px] text-text-2">{b.retry_recovery_display}</div>
            </div>
          </div>
          <div className="border-b border-line grid grid-cols-2 divide-x divide-line">
            <div className="p-4">
              <div className="telemetry text-text-3">Escalated</div>
              <div className="text-[15px] text-text mt-1">{b.escalated}</div>
              <div className="font-mono text-[13px] text-text-2">{b.escalated_display}</div>
            </div>
            <div className="p-4">
              <div className="telemetry text-text-3">Validation failures</div>
              <div className="text-[15px] text-text mt-1">{b.validation_failures}</div>
              <div className="font-mono text-[13px] text-text-2">of {b.eligible} eligible</div>
            </div>
          </div>
          {b.validation_evidence_categories && b.validation_evidence_categories.length > 0 && (
            <div className="text-[14px] text-text-2">
              <span className="telemetry text-text-3 mr-2">Validation evidence categories:</span>
              {b.validation_evidence_categories.join(' · ')}
            </div>
          )}
        </div>
      )}
    </div>
  );

  // 16.3 No evaluations state
  if (evalsLoaded && evaluations.length === 0 && !selectedEvalId) {
    return (
      <div className="pt-12 max-w-[960px] space-y-6">
        <div className="telemetry text-text-3">REPORT</div>
        <h1 className="text-[clamp(2.5rem,5vw,4.5rem)] font-bold tracking-[-0.04em] leading-[1.0] text-text">
          No evaluation records.
        </h1>
        <p className="text-[16px] text-text-2 max-w-xl">
          AegisCI has no completed evaluation records to report. Records appear here once an evaluation is stored.
        </p>
      </div>
    );
  }

  return (
    <div className="pt-8 space-y-12">
      {/* 16.2.2 Heading and scope line */}
      <header className="space-y-4">
        <div className="flex items-center justify-between">
          <span className="telemetry text-text-3">REPORT</span>
          <div className="flex items-center space-x-4">
            <button
              type="button"
              onClick={() => fetchReportData(true)}
              disabled={isRefreshing || isLoading || !selectedEvalId}
              className="telemetry text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
            >
              {isRefreshing ? 'Refreshing.' : 'Refresh'}
            </button>
            {lastUpdatedTime && (
              <span className="telemetry text-text-3">Updated {lastUpdatedTime}</span>
            )}
          </div>
        </div>

        <div className="overflow-hidden">
          <h1 className="text-[clamp(2.5rem,5vw,4.5rem)] font-bold tracking-[-0.04em] leading-[1.0] text-text motion-safe:animate-[maskReveal_650ms_cubic-bezier(0.16,1,0.3,1)_forwards]">
            Report
          </h1>
        </div>

        {!isLoading && report && (
          <p className="text-[16px] text-text-2">
            {report.eligible_scenarios} eligible scenarios of {report.total_scenarios} in {report.scope_label}.
          </p>
        )}
      </header>

      {/* 16.2.3 Evaluation selector */}
      {evaluations.length > 0 && (
        <section aria-label="Evaluation selector" className="max-w-[960px] space-y-2">
          <label htmlFor="evaluation-select" className="block telemetry text-text-3">
            Evaluation
          </label>
          <select
            id="evaluation-select"
            value={selectedEvalId}
            onChange={(e) => handleSelectEvaluation(e.target.value)}
            className="w-full sm:w-auto min-w-[320px] bg-canvas text-text border border-line font-mono text-[13px] px-3 py-2 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            {evaluations.map((ev) => (
              <option key={ev.evaluation_id} value={ev.evaluation_id}>
                {ev.label}
              </option>
            ))}
          </select>
          {report && (
            <p className="text-[14px] text-text-2">
              Scope: {report.scope_kind}. Eligibility rules are listed under Methodology.
            </p>
          )}
        </section>
      )}

      {/* 16.3 Error / Invalid ID / Not found / Loading states */}
      {errorStatus === 422 ? (
        <div className="py-16 text-center border border-line bg-surface space-y-4">
          <p className="text-[18px] text-text">This evaluation ID is not valid.</p>
          <button
            type="button"
            onClick={handleClearSelection}
            className="font-mono text-[13px] text-text border border-line-strong px-4 py-1.5 bg-transparent cursor-pointer"
          >
            Clear selection
          </button>
        </div>
      ) : errorStatus === 404 ? (
        <div className="py-16 text-center border border-line bg-surface space-y-4">
          <p className="text-[18px] text-text">Evaluation not found.</p>
          <button
            type="button"
            onClick={handleClearSelection}
            className="font-mono text-[13px] text-text border border-line-strong px-4 py-1.5 bg-transparent cursor-pointer"
          >
            Clear selection
          </button>
        </div>
      ) : loadError && !report ? (
        <div className="py-16 text-center border border-line bg-surface space-y-4">
          <div className="flex items-center justify-center gap-2">
            <span className="w-2 h-2 rounded-full bg-signal-red" />
            <span className="font-mono text-sm text-signal-red">Couldn't load this evaluation.</span>
          </div>
          {lastUpdatedTime && <p className="telemetry text-text-3">Last updated {lastUpdatedTime}</p>}
          <button
            type="button"
            onClick={() => fetchReportData(false)}
            className="font-mono text-[13px] text-text border border-line-strong px-4 py-1.5 bg-transparent cursor-pointer"
          >
            Retry
          </button>
        </div>
      ) : isLoading && !report ? (
        <div className="space-y-6" aria-busy="true">
          <div className="telemetry text-text-3">Loading metrics.</div>
          <div className="border-y border-line divide-y divide-line">
            <div className="h-[56px] px-4 flex items-center telemetry text-text-3">Loading scenario results.</div>
            <div className="h-[56px] px-4 flex items-center telemetry text-text-3">Loading scenario results.</div>
            <div className="h-[56px] px-4 flex items-center telemetry text-text-3">Loading scenario results.</div>
          </div>
        </div>
      ) : report ? (
        <>
          {/* 16.2.4 & 16.2.5 Metric summary */}
          {report.eligible_scenarios === 0 ? (
            <div className="border border-line bg-surface p-8 max-w-[960px] space-y-2">
              <h2 className="text-[18px] font-medium text-text">
                No eligible scenarios in this evaluation.
              </h2>
              <p className="text-[16px] text-text-2">
                {report.excluded_scenarios} record(s) excluded from autonomous metric denominators.
              </p>
            </div>
          ) : (
            <MetricSummarySection metrics={report.metrics} />
          )}

          {/* 16.2.6 Per-incident scenario results table */}
          <ScenarioResultsTable
            incidents={report.incidents}
            eligibilityCounts={report.eligibility_counts}
            outcomeOptions={report.outcome_options}
            eligibilityFilter={eligibility}
            typeFilter={typeFilter}
            outcomeFilter={outcomeFilter}
            escalationFilter={escalationFilter}
            sortCol={sortCol}
            sortDir={sortDir}
            selectedEvidenceIds={evidenceIds}
            onFilterChange={handleFilterChange}
            onSortChange={handleSortChange}
            onClearFilters={handleClearFilters}
            onToggleEvidence={handleToggleEvidence}
            onNavigateToRun={onNavigateToRun}
            onNavigateToEscalation={onNavigateToEscalation}
          />

          {/* 16.2.7 Functional and security breakdown */}
          <section aria-label="Functional and security breakdown" className="grid grid-cols-1 lg:grid-cols-2 gap-8">
            {renderBreakdownBlock('FUNCTIONAL', report.breakdown.functional)}
            {renderBreakdownBlock('SECURITY', report.breakdown.security)}
          </section>

          {/* 16.2.8 Retry and convergence analysis */}
          <RetryConvergenceChart
            distribution={report.retry_analysis.distribution}
            eligibleCount={report.eligible_scenarios}
            recoveryDisplay={report.retry_analysis.recovery_display}
            recoveryNumerator={report.retry_analysis.recovery_numerator}
            recoveryDenominator={report.retry_analysis.recovery_denominator}
          />

          {/* 16.2.9 Escalation analysis */}
          <section aria-label="Escalation analysis" className="max-w-[960px] space-y-6">
            <div className="telemetry text-text-3">ESCALATION ANALYSIS</div>
            {report.escalation_analysis.escalated_count === 0 ? (
              <p className="text-[16px] text-text-2">No escalations in this evaluation.</p>
            ) : (
              <>
                <div className="border-y border-line grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-line">
                  <div className="p-4">
                    <div className="telemetry text-text-3">Escalated</div>
                    <div className="text-[15px] text-text mt-1">{report.escalation_analysis.escalated_count}</div>
                  </div>
                  <div className="p-4">
                    <div className="telemetry text-text-3">Functional escalations</div>
                    <div className="text-[15px] text-text mt-1">{report.escalation_analysis.functional_escalations}</div>
                  </div>
                  <div className="p-4">
                    <div className="telemetry text-text-3">Security escalations</div>
                    <div className="text-[15px] text-text mt-1">{report.escalation_analysis.security_escalations}</div>
                  </div>
                  <div className="p-4">
                    <div className="telemetry text-text-3">Escalation rate</div>
                    <div className="font-mono text-[13px] text-text mt-1">{report.escalation_analysis.escalation_rate_display}</div>
                  </div>
                </div>
                <div className="border-b border-line grid grid-cols-2 divide-x divide-line">
                  <div className="p-4">
                    <div className="telemetry text-text-3">Manually resolved</div>
                    <div className="text-[15px] text-text mt-1">{report.escalation_analysis.manually_resolved_count}</div>
                  </div>
                  <div className="p-4">
                    <div className="telemetry text-text-3">Unresolved after escalation</div>
                    <div className="text-[15px] text-text mt-1">{report.escalation_analysis.unresolved_count}</div>
                  </div>
                </div>

                {Object.keys(report.escalation_analysis.attempts_before_escalation).length > 0 && (
                  <dl className="divide-y divide-line border-t border-line">
                    {Object.entries(report.escalation_analysis.attempts_before_escalation).map(([k, v]) => (
                      <div key={k} className="py-2.5 flex justify-between text-[15px] text-text-2">
                        <dt className="font-mono text-[13px] text-text-3">Attempts before escalation ({k})</dt>
                        <dd className="font-mono text-[13px] text-text">{v}</dd>
                      </div>
                    ))}
                  </dl>
                )}

                {report.escalation_analysis.reasons.length > 0 && (
                  <div className="space-y-2">
                    <div className="telemetry text-text-3">RECORDED ESCALATION REASONS</div>
                    <div className="divide-y divide-line border-y border-line">
                      {report.escalation_analysis.reasons.map((r, i) => (
                        <div key={i} className="py-3 flex items-baseline justify-between gap-4">
                          <span className="text-[16px] text-text-2">{r.reason}</span>
                          <span className="font-mono text-[13px] text-text-3 shrink-0">{r.count}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                <p className="text-[15px] text-text-2">
                  Autonomous outcome and engineering outcome are separate. Manual resolution is not counted as autonomous remediation.
                </p>
              </>
            )}
          </section>

          {/* 16.2.10 Baseline comparison */}
          <section aria-label="Baseline comparison" className="max-w-[960px] border-y border-line-strong py-8 space-y-4">
            <div className="telemetry text-text-3">BASELINE COMPARISON</div>
            {report.baseline_comparison.available && report.baseline_comparison.rows ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-line telemetry text-text-3">
                      <th className="py-2 px-3">Metric</th>
                      <th className="py-2 px-3">Baseline</th>
                      <th className="py-2 px-3">Debate</th>
                      <th className="py-2 px-3">Difference</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-line">
                    {report.baseline_comparison.rows.map((r, i) => (
                      <tr key={i}>
                        <td className="py-2.5 px-3 text-[15px] text-text">{r.metric}</td>
                        <td className="py-2.5 px-3 font-mono text-[13px] text-text-2">{r.baseline}</td>
                        <td className="py-2.5 px-3 font-mono text-[13px] text-text-2">{r.debate}</td>
                        <td className="py-2.5 px-3 font-mono text-[13px] text-text">{r.difference || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="space-y-2">
                <h2 className="text-[18px] font-medium text-text">
                  Baseline comparison is unavailable for this evaluation.
                </h2>
                <p className="text-[16px] text-text-2">
                  {report.baseline_comparison.reason}
                </p>
              </div>
            )}
          </section>

          {/* 16.2.11 Representative evidence */}
          <RepresentativeEvidenceSection
            selectedIncidents={selectedEvidenceItems}
            onRemoveEvidence={handleToggleEvidence}
            onNavigateToRun={onNavigateToRun}
            onNavigateToEscalation={onNavigateToEscalation}
          />

          {/* Methodology & Limitations */}
          <section aria-label="Methodology and limitations" className="max-w-[960px] space-y-6">
            <div className="telemetry text-text-3">METHODOLOGY</div>
            <dl className="divide-y divide-line border-y border-line">
              <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                <dt className="telemetry text-text-3">Eligibility rules</dt>
                <dd className="md:col-span-2 text-[16px] text-text-2">{report.methodology.eligibility_rules}</dd>
              </div>
              <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                <dt className="telemetry text-text-3">Success definition</dt>
                <dd className="md:col-span-2 text-[16px] text-text-2">{report.methodology.success_definition}</dd>
              </div>
              <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                <dt className="telemetry text-text-3">Validation criteria</dt>
                <dd className="md:col-span-2 text-[16px] text-text-2">{report.methodology.validation_criteria}</dd>
              </div>
              <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                <dt className="telemetry text-text-3">Retry limits</dt>
                <dd className="md:col-span-2 text-[16px] text-text-2">{report.methodology.retry_limits}</dd>
              </div>
              {report.not_reported_metrics.length > 0 && (
                <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                  <dt className="telemetry text-text-3">Not reported</dt>
                  <dd className="md:col-span-2 space-y-1 text-[15px] text-text-2">
                    {report.not_reported_metrics.map((nr, i) => (
                      <div key={i}>
                        <span className="font-mono text-[12px] text-text">{nr.label}:</span> {nr.reason}
                      </div>
                    ))}
                  </dd>
                </div>
              )}
            </dl>

            {report.limitations.length > 0 && (
              <div className="space-y-2">
                <div className="telemetry text-text-3">LIMITATIONS</div>
                <ul className="list-disc pl-5 space-y-1 text-[16px] text-text-2">
                  {report.limitations.map((lim, i) => (
                    <li key={i}>{lim}</li>
                  ))}
                </ul>
              </div>
            )}
          </section>

          {/* 16.2.12 Export panel */}
          <ExportPanel
            evaluationId={report.evaluation_id}
            scopeLabel={report.scope_label}
            totalScenarios={report.total_scenarios}
            eligibleScenarios={report.eligible_scenarios}
          />
        </>
      ) : null}
    </div>
  );
};

