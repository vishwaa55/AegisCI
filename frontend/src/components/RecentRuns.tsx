import React, { useEffect, useState, useCallback } from 'react';
import { api } from '../api/client';
import { RunSummary } from '../types';
import { formatStatus } from '../utils/statusMapping';
import { formatLocalDateTime, formatLocalTime } from '../utils/dateTime';

interface RecentRunsProps {
  refreshTrigger: number;
  onNavigateToLive?: (runId: string) => void;
}

const ACTIVE_STATUSES = new Set([
  'queued',
  'pending',
  'processing',
  'running',
  'analyzing',
  'patching',
]);

const ESCALATED_STATUSES = new Set(['escalated', 'security_escalated']);

export const RecentRuns: React.FC<RecentRunsProps> = ({
  refreshTrigger,
  onNavigateToLive,
}) => {
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [total, setTotal] = useState<number>(0);
  const [loading, setLoading] = useState<boolean>(true);
  const [error, setError] = useState<string | null>(null);
  const [lastUpdatedAt, setLastUpdatedAt] = useState<string | null>(null);

  const fetchRuns = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getRuns(50);
      setRuns(data.items);
      setTotal(data.total);
      setLastUpdatedAt(new Date().toISOString());
    } catch (err: any) {
      setError(err.message || 'Failed to load runs');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchRuns();
  }, [fetchRuns, refreshTrigger]);

  const activeRuns = runs.filter((r) =>
    ACTIVE_STATUSES.has((r.status || '').toLowerCase())
  );
  const needsReviewRuns = runs.filter((r) =>
    ESCALATED_STATUSES.has((r.status || '').toLowerCase())
  );
  const previousRuns = runs.filter(
    (r) => !ACTIVE_STATUSES.has((r.status || '').toLowerCase())
  );

  // Poll every 5s while any run is active
  useEffect(() => {
    if (activeRuns.length === 0) return;
    const timer = setInterval(fetchRuns, 5000);
    return () => clearInterval(timer);
  }, [activeRuns.length, fetchRuns]);

  const renderRunRow = (run: RunSummary, showActiveDetails: boolean = false) => {
    const statusInfo = formatStatus(run.status);
    const shortSha =
      run.commit_sha && run.commit_sha !== 'head'
        ? run.commit_sha.slice(0, 8)
        : null;
    return (
      <tr
        key={run.run_id}
        className="hover:bg-raised transition-colors duration-150 group"
      >
        <td className="px-6 sm:px-8 py-4 text-[13px] font-mono text-text">
          <div>{run.repository}</div>
          {shortSha && (
            <div className="text-[11px] text-text-3 mt-0.5">{shortSha}</div>
          )}
        </td>
        <td className="px-4 py-4 text-[13px] font-mono text-text-2">
          {run.branch}
        </td>
        <td className="px-4 py-4 text-[13px] font-mono text-text-3">
          {run.run_id}
        </td>
        <td className="px-4 py-4">
          <span className="telemetry text-text-2 uppercase">{run.run_type}</span>
        </td>
        {showActiveDetails && (
          <td className="px-4 py-4">
            <span className="telemetry text-text-2 uppercase">
              {run.current_stage || 'starting'}
            </span>
          </td>
        )}
        <td className="px-4 py-4">
          <div className="flex items-center space-x-2">
            <span
              className={`w-[6px] h-[6px] rounded-full ${statusInfo.dotClass}`}
            />
            <span className={`telemetry ${statusInfo.textClass}`}>
              {statusInfo.label}
            </span>
          </div>
        </td>
        <td className="px-4 py-4 text-[12px] font-mono text-text-3 whitespace-nowrap">
          {formatLocalDateTime(
            showActiveDetails ? run.started_at || run.created_at : run.created_at
          )}
        </td>
        <td className="px-4 pr-6 sm:pr-8 py-4 text-right">
          {onNavigateToLive && (
            <button
              type="button"
              onClick={() => onNavigateToLive(run.run_id)}
              title={`Inspect ${run.run_id} in Live execution`}
              className="text-text-3 hover:text-text transition-colors text-xs font-mono px-2 py-1 border border-transparent hover:border-line rounded-[2px] cursor-pointer"
            >
              →
            </button>
          )}
        </td>
      </tr>
    );
  };

  return (
    <section className="space-y-8">
      {/* Section 1: Currently Running */}
      <div className="bg-surface border border-line">
        <div className="px-6 sm:px-8 py-5 border-b border-line flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="flex items-baseline space-x-3">
            <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-text">
              Currently Running
            </h2>
            <span className="telemetry text-text-3 tabular-nums">
              {activeRuns.length}
            </span>
          </div>

          <div className="flex items-center space-x-4">
            {lastUpdatedAt && (
              <span className="telemetry text-text-3">
                Updated {formatLocalTime(lastUpdatedAt)}
              </span>
            )}
            <button
              type="button"
              onClick={fetchRuns}
              disabled={loading}
              className="telemetry text-text-2 hover:text-text transition-colors duration-150 cursor-pointer disabled:opacity-50"
            >
              {loading ? 'Refreshing' : 'Refresh'}
            </button>
          </div>
        </div>

        {activeRuns.length === 0 ? (
          <div className="px-6 sm:px-8 py-6 text-[13px] text-text-3">
            No active executions right now.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-line text-left">
                  <th className="px-6 sm:px-8 py-3 telemetry text-text-3 font-medium">Repository</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Branch</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Run ID</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Type</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Stage</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Status</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Started</th>
                  <th className="px-4 pr-6 sm:pr-8 py-3 telemetry text-text-3 font-medium text-right" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {activeRuns.map((run) => renderRunRow(run, true))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Section 2: Needs Review (Unresolved Escalations) */}
      {needsReviewRuns.length > 0 && (
        <div className="bg-surface border border-line">
          <div className="px-6 sm:px-8 py-4 border-b border-line flex items-baseline space-x-3">
            <h2 className="text-[18px] font-semibold tracking-[-0.02em] text-text">
              Needs Review
            </h2>
            <span className="telemetry text-text-3 tabular-nums">
              {needsReviewRuns.length}
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-line text-left">
                  <th className="px-6 sm:px-8 py-3 telemetry text-text-3 font-medium">Repository</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Branch</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Run ID</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Type</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Status</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Created</th>
                  <th className="px-4 pr-6 sm:pr-8 py-3 telemetry text-text-3 font-medium text-right" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {needsReviewRuns.map((run) => renderRunRow(run, false))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Section 3: Previous Runs */}
      <div className="bg-surface border border-line">
        <div className="px-6 sm:px-8 py-5 border-b border-line flex items-baseline space-x-3">
          <h2 className="text-[20px] font-semibold tracking-[-0.02em] text-text">
            Previous Runs
          </h2>
          <span className="telemetry text-text-3 tabular-nums">
            {total > previousRuns.length ? previousRuns.length : total}
          </span>
        </div>

        {error ? (
          <div className="p-8 text-center">
            <p className="text-[14px] text-signal-red font-mono">{error}</p>
          </div>
        ) : previousRuns.length === 0 && !loading ? (
          <div className="p-8 text-center">
            <p className="text-[14px] text-text-3">No previous runs yet.</p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-line text-left">
                  <th className="px-6 sm:px-8 py-3 telemetry text-text-3 font-medium">Repository</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Branch</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Run ID</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Type</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Status</th>
                  <th className="px-4 py-3 telemetry text-text-3 font-medium">Created</th>
                  <th className="px-4 pr-6 sm:pr-8 py-3 telemetry text-text-3 font-medium text-right" />
                </tr>
              </thead>
              <tbody className="divide-y divide-line">
                {previousRuns.map((run) => renderRunRow(run, false))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
};
