import React, { useEffect, useState, useCallback, useRef } from 'react';
import { api } from '../../api/client';
import type { EscalationItem } from '../../types';
import { formatEscalationStatus } from '../../utils/statusMapping';
import { formatLocalDateTimeParts, parseUtcTimestamp } from '../../utils/dateTime';
import { middleTruncate } from '../../utils/diffParser';

interface EscalationsListViewProps {
  onOpenIncident: (incidentId: string) => void;
  onNavigateToStart: () => void;
  onUpdateFooterState?: (state: {
    lastUpdatedTime: string | null;
    onRefresh: () => void;
  }) => void;
}

const VALID_STATUS = new Set(['all', 'awaiting', 'resolved']);
const VALID_PIPELINE = new Set(['all', 'functional', 'security']);
const VALID_SORT = new Set(['newest', 'oldest']);

export function parseEscalationQuery(search: string) {
  const params = new URLSearchParams(search);
  const rawStatus = params.get('status') || 'all';
  const rawPipeline = params.get('pipeline') || 'all';
  const rawSort = params.get('sort') || 'newest';

  const status = VALID_STATUS.has(rawStatus) ? rawStatus : 'all';
  const pipeline = VALID_PIPELINE.has(rawPipeline) ? rawPipeline : 'all';
  const sort = VALID_SORT.has(rawSort) ? rawSort : 'newest';

  const needsReplace =
    (params.has('status') && status === 'all') ||
    (params.has('status') && !VALID_STATUS.has(rawStatus)) ||
    (params.has('pipeline') && pipeline === 'all') ||
    (params.has('pipeline') && !VALID_PIPELINE.has(rawPipeline)) ||
    (params.has('sort') && sort === 'newest') ||
    (params.has('sort') && !VALID_SORT.has(rawSort));

  return { status, pipeline, sort, needsReplace };
}

export const EscalationsListView: React.FC<EscalationsListViewProps> = ({
  onOpenIncident,
  onNavigateToStart,
  onUpdateFooterState,
}) => {
  const initialQuery = parseEscalationQuery(window.location.search);
  const [statusFilter, setStatusFilter] = useState<string>(initialQuery.status);
  const [pipelineFilter, setPipelineFilter] = useState<string>(initialQuery.pipeline);
  const [sortOrder, setSortOrder] = useState<string>(initialQuery.sort);

  const [itemsMap, setItemsMap] = useState<Map<string, EscalationItem>>(new Map());
  const [orderedIds, setOrderedIds] = useState<string[]>([]);
  const [counts, setCounts] = useState<{ all: number; awaiting: number; resolved: number } | null>(null);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [hasMore, setHasMore] = useState<boolean>(false);

  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [isLoadingMore, setIsLoadingMore] = useState<boolean>(false);
  const [loadError, setLoadError] = useState<boolean>(false);
  const [lastUpdatedTime, setLastUpdatedTime] = useState<string | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);

  const syncQueryToUrl = useCallback((status: string, pipeline: string, sort: string) => {
    const url = new URL(window.location.href);
    url.searchParams.delete('incident');
    if (status === 'all') url.searchParams.delete('status');
    else url.searchParams.set('status', status);

    if (pipeline === 'all') url.searchParams.delete('pipeline');
    else url.searchParams.set('pipeline', pipeline);

    if (sort === 'newest') url.searchParams.delete('sort');
    else url.searchParams.set('sort', sort);

    window.history.replaceState({}, '', url.toString());
  }, []);

  // Normalize invalid query parameters on mount
  useEffect(() => {
    if (initialQuery.needsReplace) {
      syncQueryToUrl(initialQuery.status, initialQuery.pipeline, initialQuery.sort);
    }
  }, []);

  const formatNow = () =>
    new Date().toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });

  const fetchList = useCallback(
    async (opts: { append?: boolean; cursor?: string | null; isManualRefresh?: boolean } = {}) => {
      const { append = false, cursor = null, isManualRefresh = false } = opts;

      if (!append) {
        if (abortControllerRef.current) {
          abortControllerRef.current.abort();
        }
        abortControllerRef.current = new AbortController();
        if (isManualRefresh) setIsRefreshing(true);
        else setIsLoading(true);
      } else {
        setIsLoadingMore(true);
      }

      setLoadError(false);

      try {
        const resp = await api.getEscalations(
          {
            status: statusFilter,
            pipeline: pipelineFilter,
            sort: sortOrder,
            limit: 50,
            cursor: append ? cursor : null,
          },
          abortControllerRef.current?.signal
        );

        setCounts(resp.counts);
        setNextCursor(resp.next_cursor);
        setHasMore(resp.has_more);

        if (append) {
          setItemsMap((prev) => {
            const next = new Map(prev);
            for (const item of resp.items) {
              next.set(item.incident_id, item);
            }
            return next;
          });
          setOrderedIds((prev) => {
            const seen = new Set(prev);
            const added: string[] = [];
            for (const item of resp.items) {
              if (!seen.has(item.incident_id)) {
                seen.add(item.incident_id);
                added.push(item.incident_id);
              }
            }
            return [...prev, ...added];
          });
        } else {
          const freshMap = new Map<string, EscalationItem>();
          const freshIds: string[] = [];
          for (const item of resp.items) {
            if (!freshMap.has(item.incident_id)) {
              freshMap.set(item.incident_id, item);
              freshIds.push(item.incident_id);
            }
          }
          setItemsMap(freshMap);
          setOrderedIds(freshIds);
        }

        const nowStr = formatNow();
        setLastUpdatedTime(nowStr);
      } catch (err: any) {
        if (err.name === 'AbortError') return;
        setLoadError(true);
      } finally {
        setIsLoading(false);
        setIsRefreshing(false);
        setIsLoadingMore(false);
      }
    },
    [statusFilter, pipelineFilter, sortOrder]
  );

  useEffect(() => {
    fetchList();
    return () => {
      if (abortControllerRef.current) abortControllerRef.current.abort();
    };
  }, [fetchList]);

  useEffect(() => {
    if (onUpdateFooterState) {
      onUpdateFooterState({
        lastUpdatedTime,
        onRefresh: () => fetchList({ isManualRefresh: true }),
      });
    }
  }, [lastUpdatedTime, fetchList, onUpdateFooterState]);

  const handleFilterChange = (nextStatus: string, nextPipeline: string, nextSort: string) => {
    setStatusFilter(nextStatus);
    setPipelineFilter(nextPipeline);
    setSortOrder(nextSort);
    syncQueryToUrl(nextStatus, nextPipeline, nextSort);
  };

  const clearFilters = () => {
    handleFilterChange('all', 'all', 'newest');
  };

  const items = orderedIds.map((id) => itemsMap.get(id)!).filter(Boolean);
  const hasActiveFilters = statusFilter !== 'all' || pipelineFilter !== 'all' || sortOrder !== 'newest';

  const buildRowHref = (incidentId: string) => {
    const url = new URL(window.location.href);
    url.pathname = '/escalations';
    url.searchParams.set('incident', incidentId);
    return url.pathname + url.search;
  };

  return (
    <div className="max-w-[960px] mx-auto pt-8 space-y-8">
      {/* 4.2 Heading and summary line */}
      <header className="space-y-4">
        <div className="flex items-center justify-between">
          <span className="telemetry text-text-3">ESCALATIONS</span>
          <div className="flex items-center space-x-4">
            <button
              type="button"
              onClick={() => fetchList({ isManualRefresh: true })}
              disabled={isRefreshing || isLoading}
              className="telemetry text-text-2 hover:text-text transition-colors duration-150 bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-canvas"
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
            Escalations
          </h1>
        </div>

        {!isLoading && counts !== null && (
          <p className="text-[16px] text-text-2 leading-[1.55]">
            {counts.awaiting} awaiting human review, {counts.resolved} manually resolved
          </p>
        )}
      </header>

      {/* 4.3 Filter bar */}
      <div className="border-y border-line py-3 flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        {/* Segmented control */}
        <div className="flex flex-wrap items-center gap-4 sm:gap-6" role="tablist" aria-label="Escalation status filter">
          {[
            { id: 'all', label: 'All', count: counts?.all },
            { id: 'awaiting', label: 'Awaiting human review', count: counts?.awaiting },
            { id: 'resolved', label: 'Manually resolved', count: counts?.resolved },
          ].map((seg) => {
            const isActive = statusFilter === seg.id;
            return (
              <button
                key={seg.id}
                type="button"
                role="tab"
                aria-selected={isActive}
                onClick={() => handleFilterChange(seg.id, pipelineFilter, sortOrder)}
                className={`relative px-1.5 py-1 text-[14px] font-sans transition-colors duration-150 cursor-pointer bg-transparent border-none rounded-[2px] hover:bg-raised focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-canvas ${
                  isActive ? 'text-text font-medium' : 'text-text-2'
                }`}
              >
                <span>{seg.label}</span>
                {seg.count !== undefined && (
                  <span className="ml-2 font-mono text-[11px] text-text-3">{seg.count}</span>
                )}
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

        {/* Pipeline & Sort selects */}
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center gap-3">
          <label className="sr-only" htmlFor="pipeline-filter">
            Pipeline
          </label>
          <select
            id="pipeline-filter"
            value={pipelineFilter}
            onChange={(e) => handleFilterChange(statusFilter, e.target.value, sortOrder)}
            className="bg-canvas text-text border border-line font-mono text-[13px] px-3 py-1.5 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            <option value="all">All pipelines</option>
            <option value="functional">Functional</option>
            <option value="security">Security</option>
          </select>

          <label className="sr-only" htmlFor="sort-order">
            Sort order
          </label>
          <select
            id="sort-order"
            value={sortOrder}
            onChange={(e) => handleFilterChange(statusFilter, pipelineFilter, e.target.value)}
            className="bg-canvas text-text border border-line font-mono text-[13px] px-3 py-1.5 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            <option value="newest">Newest first</option>
            <option value="oldest">Oldest first</option>
          </select>
        </div>
      </div>

      {/* 4.5 List States & 4.4 Escalation Rows */}
      {isLoading && items.length === 0 ? (
        <div className="border-y border-line divide-y divide-line" aria-busy="true">
          <div className="h-[96px] px-4 flex items-center telemetry text-text-3">Loading escalations.</div>
          <div className="h-[96px] px-4 flex items-center telemetry text-text-3">Loading escalations.</div>
          <div className="h-[96px] px-4 flex items-center telemetry text-text-3">Loading escalations.</div>
        </div>
      ) : loadError && items.length === 0 ? (
        <div className="py-16 text-center border border-line bg-surface space-y-4">
          <div className="flex items-center justify-center gap-2">
            <span className="w-2 h-2 rounded-full bg-signal-red" />
            <span className="text-sm font-mono text-signal-red">Couldn't load escalations.</span>
          </div>
          {lastUpdatedTime && (
            <p className="telemetry text-text-3">Last updated {lastUpdatedTime}</p>
          )}
          <button
            type="button"
            onClick={() => fetchList()}
            className="text-sm font-mono text-text hover:underline bg-transparent border border-line-strong px-4 py-1.5 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            Retry
          </button>
        </div>
      ) : items.length === 0 && !hasActiveFilters && counts?.all === 0 ? (
        <div className="py-20 text-center border border-line bg-surface space-y-4 px-6">
          <h2 className="text-[18px] font-medium text-text">No escalations recorded.</h2>
          <p className="text-[16px] text-text-2 max-w-md mx-auto">
            AegisCI has not escalated any incident. Escalated incidents appear here.
          </p>
          <div>
            <button
              type="button"
              onClick={onNavigateToStart}
              className="text-sm font-mono text-text border border-line-strong px-4 py-2 hover:bg-raised cursor-pointer bg-transparent focus:outline-none focus:ring-2 focus:ring-signal-blue"
            >
              Go to Start
            </button>
          </div>
        </div>
      ) : items.length === 0 ? (
        <div className="py-16 text-center border border-line bg-surface space-y-4 px-6">
          <p className="text-[16px] text-text-2">No escalations match these filters.</p>
          <button
            type="button"
            onClick={clearFilters}
            className="text-sm font-mono text-text border border-line-strong px-4 py-2 hover:bg-raised cursor-pointer bg-transparent focus:outline-none focus:ring-2 focus:ring-signal-blue"
          >
            Clear filters
          </button>
        </div>
      ) : (
        <div className="relative">
          {/* Spine line through 96px left column */}
          <div
            aria-hidden="true"
            className="hidden md:block absolute left-[84px] top-0 bottom-0 w-[1px] bg-line pointer-events-none"
          />

          <div className="divide-y divide-line border-b border-line">
            {items.map((item) => {
              // Defensive invalid record guard (4.5)
              if (!item || !item.incident_id || !item.repository) {
                console.error('Invalid escalation record encountered:', item?.incident_id || 'unknown');
                return (
                  <div key={item?.incident_id || Math.random()} className="py-6 px-4 flex items-center gap-3">
                    <span className="w-2 h-2 rounded-full bg-signal-red shrink-0" />
                    <span className="text-sm text-signal-red">This record could not be displayed.</span>
                    {item?.incident_id && (
                      <span className="font-mono text-[13px] text-text-2">{item.incident_id}</span>
                    )}
                  </div>
                );
              }

              const statusDisplay = formatEscalationStatus(item.resolution_status);
              const parsed = parseUtcTimestamp(item.escalated_at);
              const parts = formatLocalDateTimeParts(item.escalated_at);
              const dt = {
                date: parts.date,
                time: parts.time,
                full: parsed ? parsed.toISOString() : item.escalated_at || '',
              };
              const attemptsText = item.max_attempts
                ? `ATTEMPTS ${String(item.attempts_used).padStart(2, '0')} OF ${String(item.max_attempts).padStart(2, '0')}`
                : `ATTEMPTS ${String(item.attempts_used).padStart(2, '0')}`;

              return (
                <a
                  key={item.incident_id}
                  href={buildRowHref(item.incident_id)}
                  onClick={(e) => {
                    if (!e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
                      e.preventDefault();
                      onOpenIncident(item.incident_id);
                    }
                  }}
                  className="group flex flex-col md:flex-row md:items-start gap-4 py-5 px-2 md:px-0 hover:bg-surface transition-colors duration-200 focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-canvas"
                >
                  {/* Left: 96px date/time + spine marker */}
                  <div className="md:w-[96px] shrink-0 flex md:flex-col items-center md:items-end justify-between md:justify-start pr-5 relative">
                    <div className="text-left md:text-right" title={dt.full}>
                      <div className="font-mono text-[11px] text-text-3">{dt.date}</div>
                      <div className="font-mono text-[11px] text-text-3">{dt.time}</div>
                      {item.escalated_at_source === 'run_end' && (
                        <div className="font-mono text-[10px] text-text-3 uppercase mt-0.5">run end</div>
                      )}
                    </div>
                    <span
                      aria-hidden="true"
                      className={`hidden md:block absolute right-[9px] top-1.5 w-[6px] h-[6px] ${statusDisplay.dotClass}`}
                    />
                  </div>

                  {/* Centre: ID, Repository, Reason */}
                  <div className="flex-1 min-w-0 space-y-1">
                    <div
                      className="font-mono text-[13px] text-text-2 truncate"
                      title={item.incident_id}
                    >
                      {middleTruncate(item.incident_id, 36)}
                    </div>
                    <div className="text-[18px] font-medium tracking-[-0.015em] leading-[1.35] text-text">
                      {item.repository}
                    </div>
                    {item.escalation_reason ? (
                      <p className="text-[16px] text-text-2 leading-[1.55] line-clamp-2">
                        {item.escalation_reason}
                      </p>
                    ) : (
                      <p className="text-[16px] text-text-3 leading-[1.55]">
                        No escalation reason was recorded.
                      </p>
                    )}
                  </div>

                  {/* Right: Status, Attempts, Original Status, Pipeline Pill, Category/Severity, Arrow */}
                  <div className="shrink-0 flex flex-row md:flex-col items-center md:items-end justify-between gap-2 md:text-right pl-0 md:pl-4">
                    <div className="space-y-1">
                      <div className={`font-mono text-[11px] font-medium uppercase tracking-[0.12em] ${statusDisplay.textClass}`}>
                        {statusDisplay.label}
                      </div>
                      <div className="font-mono text-[11px] text-text-2">{attemptsText}</div>
                      {item.original_status && (
                        <div className="font-mono text-[11px] text-text-3 uppercase">
                          RUN {item.original_status}
                        </div>
                      )}
                    </div>

                    <div className="flex items-center gap-3">
                      <span className="hidden md:inline-flex px-2 py-0.5 border border-line-strong rounded-[4px] font-mono text-[11px] text-text-2 uppercase">
                        {item.pipeline}
                      </span>
                      {(item.category || item.severity) && (
                        <span className="hidden md:inline font-mono text-[11px] text-text-3">
                          {[item.category, item.severity].filter(Boolean).join(' · ')}
                        </span>
                      )}
                      <span
                        aria-hidden="true"
                        className="text-sm text-text-2 transition-transform duration-200 group-hover:translate-x-[3px]"
                      >
                        ↗
                      </span>
                    </div>
                  </div>
                </a>
              );
            })}
          </div>

          {hasMore && (
            <div className="pt-6 text-center">
              <button
                type="button"
                onClick={() => fetchList({ append: true, cursor: nextCursor })}
                disabled={isLoadingMore}
                className="font-mono text-[13px] text-text-2 hover:text-text border border-line px-5 py-2 bg-transparent cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
              >
                {isLoadingMore ? 'Loading more.' : 'Load more'}
              </button>
            </div>
          )}
        </div>
      )}
    </div>
  );
};

