import React, { useEffect, useState, useRef, useCallback } from 'react';
import { api } from '../../api/client';
import type {
  RunDetailResponse,
  TimelineEvent,
  EventDetail,
} from '../../types';
import { RunStatusStrip } from './RunStatusStrip';
import { StageStrip } from './StageStrip';
import { ExecutionTimeline } from './ExecutionTimeline';
import { OutcomePanel } from './OutcomePanel';

interface LiveExecutionViewProps {
  runId: string | null;
  onNavigateToStart: () => void;
  onUpdateFooterState?: (state: {
    isLiveScreen: boolean;
    isTerminal: boolean;
    isPollingActive: boolean;
    isPollingError: boolean;
    lastUpdatedTime: string | null;
  }) => void;
}

export const LiveExecutionView: React.FC<LiveExecutionViewProps> = ({
  runId,
  onNavigateToStart,
  onUpdateFooterState,
}) => {
  // Run and events state
  const [run, setRun] = useState<RunDetailResponse | null>(null);
  const [eventsMap, setEventsMap] = useState<Map<number, TimelineEvent>>(new Map());
  const [newlyArrivedSeqs, setNewlyArrivedSeqs] = useState<Set<number>>(new Set());

  // Cached event details (seq -> EventDetail)
  const [cachedDetails, setCachedDetails] = useState<Map<number, EventDetail>>(new Map());
  const [expandedSeqs, setExpandedSeqs] = useState<Set<number>>(new Set());

  // Request & Polling lifecycle
  const [isLoadingInitial, setIsLoadingInitial] = useState<boolean>(true);
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);
  const [errorStatus, setErrorStatus] = useState<number | null>(null); // 404, 422, etc.
  const [consecutiveErrors, setConsecutiveErrors] = useState<number>(0);
  const [feedError, setFeedError] = useState<boolean>(false);
  const [lastUpdatedTime, setLastUpdatedTime] = useState<string | null>(null);

  // References to handle polling, aborting, and tracking
  const abortControllerRef = useRef<AbortController | null>(null);
  const pollTimerRef = useRef<any>(null);
  const isRequestInFlightRef = useRef<boolean>(false);
  const isTerminalRef = useRef<boolean>(false);
  const initialLoadDoneRef = useRef<boolean>(false);

  // Update Footer State helper
  const updateFooter = useCallback(
    (isPolling: boolean, isError: boolean, terminal: boolean, updatedTime: string | null) => {
      if (onUpdateFooterState) {
        onUpdateFooterState({
          isLiveScreen: true,
          isTerminal: terminal,
          isPollingActive: isPolling,
          isPollingError: isError,
          lastUpdatedTime: updatedTime,
        });
      }
    },
    [onUpdateFooterState]
  );

  // Format HH:MM:SS
  const getFormattedNow = () => {
    const now = new Date();
    return now.toLocaleTimeString([], {
      hour12: false,
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  };

  // Fetch full details for an expanded seq (cache-first)
  const handleToggleExpand = async (seq: number) => {
    if (expandedSeqs.has(seq)) {
      setExpandedSeqs((prev) => {
        const next = new Set(prev);
        next.delete(seq);
        return next;
      });
      return;
    }

    // Expanding
    setExpandedSeqs((prev) => new Set(prev).add(seq));

    if (!runId || cachedDetails.has(seq)) {
      return;
    }

    try {
      const detail = await api.getEventDetail(runId, seq);
      setCachedDetails((prev) => new Map(prev).set(seq, detail));
    } catch {
      // Failed to load event details
    }
  };

  // Fetch run & events loop
  const fetchRunData = useCallback(
    async (isBackgroundPoll: boolean = false) => {
      if (!runId) return;
      if (isRequestInFlightRef.current) return;

      isRequestInFlightRef.current = true;
      if (!isBackgroundPoll) {
        setIsRefreshing(true);
      }

      // Abort previous in-flight if any
      if (abortControllerRef.current) {
        abortControllerRef.current.abort();
      }
      abortControllerRef.current = new AbortController();
      const signal = abortControllerRef.current.signal;

      try {
        // 1. Fetch Run details
        const runData = await api.getRun(runId, signal);
        setRun(runData);
        setErrorStatus(null);
        setConsecutiveErrors(0);
        setFeedError(false);

        isTerminalRef.current = runData.is_terminal;

        // 2. Fetch Events
        let currentMap = new Map(eventsMap);
        let maxSeq = 0;
        for (const s of currentMap.keys()) {
          if (s > maxSeq) maxSeq = s;
        }

        let afterSeq = initialLoadDoneRef.current ? maxSeq : 0;
        let hasMore = true;
        const newlyAdded = new Set<number>();

        while (hasMore) {
          const eventsResp = await api.getRunEvents(runId, afterSeq, 100, signal);
          for (const ev of eventsResp.events) {
            if (!currentMap.has(ev.seq)) {
              if (initialLoadDoneRef.current) {
                newlyAdded.add(ev.seq);
              }
              currentMap.set(ev.seq, ev);
            }
          }
          hasMore = eventsResp.has_more;
          afterSeq = eventsResp.next_after_seq;
        }

        setEventsMap(currentMap);
        if (newlyAdded.size > 0) {
          setNewlyArrivedSeqs(newlyAdded);
        }

        const nowStr = getFormattedNow();
        setLastUpdatedTime(nowStr);
        updateFooter(!runData.is_terminal, false, runData.is_terminal, nowStr);
        initialLoadDoneRef.current = true;
      } catch (err: any) {
        if (err.name === 'AbortError') return;

        const status = err.status || (err.response ? err.response.status : null);
        if (status === 404 || status === 422) {
          setErrorStatus(status);
          setIsLoadingInitial(false);
          setIsRefreshing(false);
          isRequestInFlightRef.current = false;
          updateFooter(false, true, false, lastUpdatedTime);
          return;
        }

        // Network or server error
        setConsecutiveErrors((prev) => {
          const next = prev + 1;
          if (next >= 5) {
            setFeedError(true);
          }
          return next;
        });
        updateFooter(false, true, isTerminalRef.current, lastUpdatedTime);
      } finally {
        if (!signal.aborted) {
          setIsLoadingInitial(false);
          setIsRefreshing(false);
        }
        isRequestInFlightRef.current = false;
      }
    },
    [runId, eventsMap, lastUpdatedTime, updateFooter]
  );

  // Polling scheduler
  useEffect(() => {
    if (!runId) {
      setIsLoadingInitial(false);
      updateFooter(false, false, false, null);
      return;
    }

    // Reset state for new runId
    setIsLoadingInitial(true);
    setErrorStatus(null);
    setFeedError(false);
    setConsecutiveErrors(0);
    setEventsMap(new Map());
    setCachedDetails(new Map());
    setExpandedSeqs(new Set());
    initialLoadDoneRef.current = false;
    isTerminalRef.current = false;

    // Initial fetch
    fetchRunData(false);

    // Schedule polling
    const scheduleNextPoll = () => {
      if (isTerminalRef.current || feedError) return;

      // Backoff calculation: 2.5s normal, 5s on 1 error, 10s on 2+ errors
      let delay = 2500;
      if (consecutiveErrors === 1) delay = 5000;
      else if (consecutiveErrors >= 2) delay = 10000;

      pollTimerRef.current = setTimeout(async () => {
        if (!isTerminalRef.current && !feedError) {
          await fetchRunData(true);
          scheduleNextPoll();
        }
      }, delay);
    };

    scheduleNextPoll();

    return () => {
      if (pollTimerRef.current) clearTimeout(pollTimerRef.current);
      if (abortControllerRef.current) abortControllerRef.current.abort();
      isRequestInFlightRef.current = false;
    };
  }, [runId]);

  // Handle final catch-up fetch when run transitions to terminal
  useEffect(() => {
    if (run?.is_terminal && pollTimerRef.current) {
      clearTimeout(pollTimerRef.current);
      updateFooter(false, false, true, lastUpdatedTime);
    }
  }, [run?.is_terminal, lastUpdatedTime, updateFooter]);

  // Convert Map to sorted array of events
  const sortedEvents = Array.from(eventsMap.values()).sort((a, b) => a.seq - b.seq);

  // Manual Retry
  const handleRetry = () => {
    setFeedError(false);
    setConsecutiveErrors(0);
    fetchRunData(false);
  };

  // 1. No run selected state
  if (!runId) {
    return (
      <div className="py-20 text-center space-y-4 max-w-md mx-auto">
        <h2 className="text-2xl font-light text-[#E5E5E5] tracking-tight">
          No run selected.
        </h2>
        <p className="text-sm text-[#A3A3A3]">
          Select a run on Start to view its execution.
        </p>
        <div>
          <button
            type="button"
            onClick={onNavigateToStart}
            className="px-4 py-2 border border-[#333333] hover:border-[#E5E5E5] text-xs font-mono text-[#E5E5E5] transition-colors focus:outline-none focus:ring-2 focus:ring-[#3B82F6]"
          >
            Go to Start
          </button>
        </div>
      </div>
    );
  }

  // 2. Invalid run ID (422)
  if (errorStatus === 422) {
    return (
      <div className="py-20 text-center space-y-4 max-w-md mx-auto">
        <h2 className="text-2xl font-light text-[#E5E5E5] tracking-tight">
          This run ID is not valid.
        </h2>
        <div>
          <button
            type="button"
            onClick={onNavigateToStart}
            className="px-4 py-2 border border-[#333333] hover:border-[#E5E5E5] text-xs font-mono text-[#E5E5E5] transition-colors focus:outline-none focus:ring-2 focus:ring-[#3B82F6]"
          >
            Go to Start
          </button>
        </div>
      </div>
    );
  }

  // 3. Run not found (404)
  if (errorStatus === 404) {
    return (
      <div className="py-20 text-center space-y-4 max-w-md mx-auto">
        <h2 className="text-2xl font-light text-[#E5E5E5] tracking-tight">
          Run not found.
        </h2>
        <div>
          <button
            type="button"
            onClick={onNavigateToStart}
            className="px-4 py-2 border border-[#333333] hover:border-[#E5E5E5] text-xs font-mono text-[#E5E5E5] transition-colors focus:outline-none focus:ring-2 focus:ring-[#3B82F6]"
          >
            Go to Start
          </button>
        </div>
      </div>
    );
  }

  // 4. Loading initial state: three static 56px rows divided by 1px lines, with text-3 "Loading execution record." No shimmer.
  if (isLoadingInitial && !run) {
    return (
      <div className="space-y-4 py-8" aria-busy="true">
        <div className="border border-[#1F1F1F] divide-y divide-[#1F1F1F]">
          <div className="h-[56px] px-6 flex items-center text-xs font-mono text-[#737373]">
            Loading execution record.
          </div>
          <div className="h-[56px] px-6 flex items-center text-xs font-mono text-[#737373]">
            Loading execution record.
          </div>
          <div className="h-[56px] px-6 flex items-center text-xs font-mono text-[#737373]">
            Loading execution record.
          </div>
        </div>
      </div>
    );
  }

  // 5. Feed error state: static red dot and "Event feed unavailable." with Retry button. Show "Last updated HH:MM:SS" if known.
  if (feedError) {
    return (
      <div className="space-y-6">
        {run && (
          <RunStatusStrip
            run={run}
            runId={runId}
            lastEventTime={lastUpdatedTime}
            onBackToStart={onNavigateToStart}
          />
        )}
        <div className="py-16 text-center space-y-4 border border-[#1F1F1F] bg-[#0A0A0A]">
          <div className="flex items-center justify-center gap-2">
            <span className="w-2 h-2 rounded-full bg-[#EF4444]" />
            <span className="text-sm font-mono text-[#EF4444]">
              Event feed unavailable.
            </span>
          </div>
          {lastUpdatedTime && (
            <p className="text-xs font-mono text-[#737373]">
              Last updated {lastUpdatedTime}
            </p>
          )}
          <div>
            <button
              type="button"
              onClick={handleRetry}
              className="px-4 py-2 border border-[#333333] hover:border-[#E5E5E5] text-xs font-mono text-[#E5E5E5] transition-colors focus:outline-none focus:ring-2 focus:ring-[#3B82F6]"
            >
              Retry
            </button>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Run status strip */}
      {run && (
        <RunStatusStrip
          run={run}
          runId={runId}
          lastEventTime={
            sortedEvents.length > 0
              ? sortedEvents[sortedEvents.length - 1].created_at
              : run.created_at
          }
          onBackToStart={onNavigateToStart}
        />
      )}

      {/* Stage strip */}
      {run && (
        <StageStrip
          pipeline={run.pipeline || (run.run_type?.toLowerCase().includes('sec') ? 'security' : 'functional')}
          isRunActive={!run.is_terminal}
          events={sortedEvents}
        />
      )}

      {/* Main Execution Timeline or Empty Running/Queued States */}
      {sortedEvents.length === 0 ? (
        <div className="py-16 text-center border border-[#1F1F1F] bg-[#0A0A0A]">
          {run?.status === 'queued' ? (
            <p className="text-sm font-mono text-[#737373]">
              Queued. No agent has started.
            </p>
          ) : (
            <p className="text-sm font-mono text-[#737373]">
              Running. Waiting for the first recorded event.
            </p>
          )}
        </div>
      ) : (
        run && (
          <ExecutionTimeline
            run={run}
            events={sortedEvents}
            cachedDetails={cachedDetails}
            expandedSeqs={expandedSeqs}
            onToggleExpand={handleToggleExpand}
            onRefresh={() => fetchRunData(false)}
            isRefreshing={isRefreshing}
            newlyArrivedSeqs={newlyArrivedSeqs}
          />
        )
      )}

      {/* Outcome panel: shown only after the run ends */}
      {run && run.is_terminal && (
        <OutcomePanel
          run={run}
          runId={runId}
          totalEvents={sortedEvents.length}
          onBackToStart={onNavigateToStart}
        />
      )}
    </div>
  );
};
