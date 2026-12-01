import React from 'react';
import type { ReportIncidentItem } from '../../types';
import { formatReportOutcome } from '../../utils/statusMapping';
import { middleTruncate } from '../../utils/diffParser';

interface ScenarioResultsTableProps {
  incidents: ReportIncidentItem[];
  eligibilityCounts: { all: number; eligible: number; excluded: number };
  outcomeOptions: string[];
  eligibilityFilter: string;
  typeFilter: string;
  outcomeFilter: string;
  escalationFilter: string;
  sortCol: string;
  sortDir: string;
  selectedEvidenceIds: string[];
  onFilterChange: (patch: Record<string, string>) => void;
  onSortChange: (col: string) => void;
  onClearFilters: () => void;
  onToggleEvidence: (id: string) => void;
  onNavigateToRun: (runId: string) => void;
  onNavigateToEscalation: (incidentId: string) => void;
}

export const ScenarioResultsTable: React.FC<ScenarioResultsTableProps> = ({
  incidents,
  eligibilityCounts,
  outcomeOptions,
  eligibilityFilter,
  typeFilter,
  outcomeFilter,
  escalationFilter,
  sortCol,
  sortDir,
  selectedEvidenceIds,
  onFilterChange,
  onSortChange,
  onClearFilters,
  onToggleEvidence,
  onNavigateToRun,
  onNavigateToEscalation,
}) => {
  const evidenceSet = new Set(selectedEvidenceIds);

  const getAriaSort = (col: string): 'ascending' | 'descending' | 'none' => {
    if (sortCol !== col) return 'none';
    return sortDir === 'asc' ? 'ascending' : 'descending';
  };

  return (
    <section aria-label="Scenario results" className="space-y-4">
      {/* Header */}
      <div className="flex items-baseline justify-between gap-4">
        <span className="telemetry text-text-3">SCENARIO RESULTS</span>
        <span className="font-mono text-[13px] text-text-2">
          {eligibilityCounts.all} records, {eligibilityCounts.eligible} eligible
        </span>
      </div>

      {/* Filter bar (16.2.6) */}
      <div className="border-y border-line py-3 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        {/* Segmented control: Eligibility */}
        <div className="flex flex-wrap items-center gap-4 sm:gap-6" role="tablist" aria-label="Eligibility filter">
          {[
            { id: 'all', label: 'All', count: eligibilityCounts.all },
            { id: 'eligible', label: 'Eligible', count: eligibilityCounts.eligible },
            { id: 'excluded', label: 'Excluded', count: eligibilityCounts.excluded },
          ].map((seg) => {
            const isActive = eligibilityFilter === seg.id;
            return (
              <button
                key={seg.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => onFilterChange({ eligibility: seg.id })}
                className={`relative px-1.5 py-1 text-[14px] font-sans transition-colors duration-150 cursor-pointer bg-transparent border-none rounded-[2px] hover:bg-raised focus:outline-none focus:ring-2 focus:ring-signal-blue ${
                  isActive ? 'text-text font-medium' : 'text-text-2'
                }`}
              >
                <span>{seg.label}</span>
                <span className="ml-2 font-mono text-[11px] text-text-3">{seg.count}</span>
                {isActive && (
                  <span
                    className="absolute -bottom-[6px] left-0 right-0 h-[1px] bg-text pointer-events-none"
                    aria-hidden="true"
                  />
                )}
              </button>
            );
          })}
        </div>

        {/* Native selects: Type, Outcome, Escalation */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
          <select
            aria-label="Filter by type"
            value={typeFilter}
            onChange={(e) => onFilterChange({ type: e.target.value })}
            className="bg-canvas text-text border border-line font-mono text-[13px] px-3 py-1.5 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            <option value="all">All types</option>
            <option value="functional">Functional</option>
            <option value="security">Security</option>
          </select>

          <select
            aria-label="Filter by outcome"
            value={outcomeFilter}
            onChange={(e) => onFilterChange({ outcome: e.target.value })}
            className="bg-canvas text-text border border-line font-mono text-[13px] px-3 py-1.5 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            <option value="all">All outcomes</option>
            {outcomeOptions.map((opt) => (
              <option key={opt} value={opt}>
                {formatReportOutcome(opt).label}
              </option>
            ))}
          </select>

          <select
            aria-label="Filter by escalation"
            value={escalationFilter}
            onChange={(e) => onFilterChange({ escalation: e.target.value })}
            className="bg-canvas text-text border border-line font-mono text-[13px] px-3 py-1.5 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            <option value="all">All</option>
            <option value="escalated">Escalated</option>
            <option value="not_escalated">Not escalated</option>
          </select>
        </div>
      </div>

      {/* Empty matches state */}
      {incidents.length === 0 ? (
        <div className="py-12 text-center border border-line bg-surface space-y-4">
          <p className="text-[16px] text-text-2">No scenarios match these filters.</p>
          <button
            type="button"
            onClick={onClearFilters}
            className="font-mono text-[13px] text-text border border-line-strong px-4 py-1.5 bg-transparent hover:bg-raised cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            Clear filters
          </button>
        </div>
      ) : (
        <>
          {/* Desktop Table (>= 768px) */}
          <div className="hidden md:block overflow-x-auto border-b border-line">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-line telemetry text-text-3">
                  <th className="py-3 px-3 font-medium" aria-sort={getAriaSort('scenario')}>
                    <button
                      type="button"
                      onClick={() => onSortChange('scenario')}
                      className="telemetry text-text-3 hover:text-text bg-transparent border-none p-0 cursor-pointer flex items-center gap-1"
                    >
                      <span>Scenario</span>
                      {sortCol === 'scenario' && <span>{sortDir === 'asc' ? '↑' : '↓'}</span>}
                    </button>
                  </th>
                  <th className="py-3 px-3 font-medium">Type</th>
                  <th className="py-3 px-3 font-medium" aria-sort={getAriaSort('attempts')}>
                    <button
                      type="button"
                      onClick={() => onSortChange('attempts')}
                      className="telemetry text-text-3 hover:text-text bg-transparent border-none p-0 cursor-pointer flex items-center gap-1"
                    >
                      <span>Attempts</span>
                      {sortCol === 'attempts' && <span>{sortDir === 'asc' ? '↑' : '↓'}</span>}
                    </button>
                  </th>
                  <th className="py-3 px-3 font-medium" aria-sort={getAriaSort('outcome')}>
                    <button
                      type="button"
                      onClick={() => onSortChange('outcome')}
                      className="telemetry text-text-3 hover:text-text bg-transparent border-none p-0 cursor-pointer flex items-center gap-1"
                    >
                      <span>Outcome</span>
                      {sortCol === 'outcome' && <span>{sortDir === 'asc' ? '↑' : '↓'}</span>}
                    </button>
                  </th>
                  <th className="py-3 px-3 font-medium">Validation</th>
                  <th className="py-3 px-3 font-medium">Escalation</th>
                  <th className="py-3 px-3 font-medium">Eligibility</th>
                  <th className="py-3 px-3 font-medium text-right">Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {incidents.map((item) => {
                  if (!item || !item.id) {
                    console.error('Invalid scenario record:', item);
                    return (
                      <tr key={Math.random()}>
                        <td colSpan={8} className="py-4 px-3 text-signal-red text-sm">
                          <span className="inline-block w-2 h-2 rounded-full bg-signal-red mr-2" />
                          This record could not be displayed.
                        </td>
                      </tr>
                    );
                  }

                  const outcomeDisp = formatReportOutcome(item.outcome_classification);
                  const inEvidence = evidenceSet.has(item.id);

                  return (
                    <tr key={item.id} className="hover:bg-surface transition-colors duration-200">
                      <td className="py-3.5 px-3 align-top space-y-1">
                        {item.run_id ? (
                          <button
                            type="button"
                            onClick={() => onNavigateToRun(item.run_id!)}
                            title={item.id}
                            className="font-mono text-[13px] text-text-2 hover:text-text hover:underline bg-transparent border-none p-0 cursor-pointer block"
                          >
                            {middleTruncate(item.id, 30)}
                          </button>
                        ) : (
                          <span className="font-mono text-[13px] text-text-2 block" title={item.id}>
                            {middleTruncate(item.id, 30)}
                          </span>
                        )}
                        <div className="text-[16px] text-text">{item.name}</div>
                        {(item.category || item.severity) && (
                          <div className="font-mono text-[11px] text-text-3">
                            {[item.category, item.severity].filter(Boolean).join(' · ')}
                          </div>
                        )}
                      </td>

                      <td className="py-3.5 px-3 align-top font-mono text-[12px] text-text-2 uppercase">
                        {item.suite}
                      </td>

                      <td className="py-3.5 px-3 align-top font-mono text-[13px] text-text tabular-nums">
                        {item.attempts_executed}
                      </td>

                      <td className="py-3.5 px-3 align-top">
                        <span className={`font-mono text-[11px] uppercase tracking-[0.08em] ${outcomeDisp.textClass}`}>
                          {outcomeDisp.label}
                        </span>
                      </td>

                      <td className="py-3.5 px-3 align-top font-mono text-[12px] text-text-2">
                        {item.validation_outcome || '—'}
                      </td>

                      <td className="py-3.5 px-3 align-top space-y-1">
                        {item.escalation_status === 'escalated' ? (
                          <>
                            <div className="font-mono text-[11px] uppercase text-text-2">ESCALATED</div>
                            {item.human_resolution_status === 'resolved' && (
                              <div className="flex items-center gap-1.5 font-mono text-[11px] text-signal-green">
                                <span className="w-[6px] h-[6px] bg-signal-green shrink-0" />
                                <span>MANUALLY RESOLVED</span>
                              </div>
                            )}
                            {item.run_id && (
                              <button
                                type="button"
                                onClick={() => onNavigateToEscalation(item.run_id!)}
                                className="font-mono text-[11px] text-text-2 hover:text-text underline bg-transparent border-none p-0 cursor-pointer block"
                              >
                                Open escalation
                              </button>
                            )}
                          </>
                        ) : (
                          <span className="font-mono text-[12px] text-text-3">—</span>
                        )}
                      </td>

                      <td className="py-3.5 px-3 align-top space-y-1">
                        <div className="font-mono text-[12px] text-text capitalize">{item.eligibility}</div>
                        {item.exclusion_reason && (
                          <div className="text-[12px] text-text-3">{item.exclusion_reason}</div>
                        )}
                      </td>

                      <td className="py-3.5 px-3 align-top text-right">
                        <button
                          type="button"
                          onClick={() => onToggleEvidence(item.id)}
                          className="font-mono text-[12px] text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
                        >
                          {inEvidence ? 'Remove' : 'Show evidence'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Mobile Stacked Blocks (< 768px) */}
          <div className="md:hidden divide-y divide-line border-y border-line">
            {incidents.map((item) => {
              const outcomeDisp = formatReportOutcome(item.outcome_classification);
              const inEvidence = evidenceSet.has(item.id);
              return (
                <div key={item.id} className="py-4 px-2 space-y-3">
                  <div className="space-y-1">
                    <div className="font-mono text-[13px] text-text-2" title={item.id}>
                      {middleTruncate(item.id, 32)}
                    </div>
                    <div className="text-[16px] text-text font-medium">{item.name}</div>
                  </div>
                  <div className="grid grid-cols-2 gap-2">
                    <div>
                      <div className="telemetry text-text-3">Type</div>
                      <div className="font-mono text-[12px] text-text-2 uppercase">{item.suite}</div>
                    </div>
                    <div>
                      <div className="telemetry text-text-3">Attempts</div>
                      <div className="font-mono text-[12px] text-text">{item.attempts_executed}</div>
                    </div>
                    <div>
                      <div className="telemetry text-text-3">Outcome</div>
                      <div className={`font-mono text-[11px] uppercase ${outcomeDisp.textClass}`}>
                        {outcomeDisp.label}
                      </div>
                    </div>
                    <div>
                      <div className="telemetry text-text-3">Validation</div>
                      <div className="font-mono text-[12px] text-text-2">{item.validation_outcome}</div>
                    </div>
                  </div>
                  <div className="flex items-center justify-between pt-1">
                    <span className="font-mono text-[12px] text-text-3 capitalize">{item.eligibility}</span>
                    <button
                      type="button"
                      onClick={() => onToggleEvidence(item.id)}
                      className="font-mono text-[12px] text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer"
                    >
                      {inEvidence ? 'Remove' : 'Show evidence'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </>
      )}
    </section>
  );
};

