import React, { useEffect, useRef, useState } from 'react';
import type { TimelineEvent, EventDetail, RunDetailResponse } from '../../types';
import { EventRow } from './EventRow';

interface ExecutionTimelineProps {
  run: RunDetailResponse;
  events: TimelineEvent[];
  cachedDetails: Map<number, EventDetail>;
  expandedSeqs: Set<number>;
  onToggleExpand: (seq: number) => void;
  onRefresh: () => void;
  isRefreshing: boolean;
  newlyArrivedSeqs?: Set<number>;
}

export const ExecutionTimeline: React.FC<ExecutionTimelineProps> = ({
  run,
  events,
  cachedDetails,
  expandedSeqs,
  onToggleExpand,
  onRefresh,
  isRefreshing,
  newlyArrivedSeqs = new Set(),
}) => {
  const bottomSentinelRef = useRef<HTMLDivElement>(null);
  const [isNearBottom, setIsNearBottom] = useState(true);
  const [unseenCount, setUnseenCount] = useState(0);
  const prevEventsLengthRef = useRef(events.length);

  // Monitor if user is near bottom
  useEffect(() => {
    const sentinel = bottomSentinelRef.current;
    if (!sentinel) return;

    const observer = new IntersectionObserver(
      ([entry]) => {
        const near = entry.isIntersecting;
        setIsNearBottom(near);
        if (near) {
          setUnseenCount(0);
        }
      },
      { threshold: 0.1 }
    );

    observer.observe(sentinel);
    return () => observer.disconnect();
  }, []);

  // When events count increases:
  useEffect(() => {
    if (events.length > prevEventsLengthRef.current) {
      const added = events.length - prevEventsLengthRef.current;
      if (!isNearBottom) {
        setUnseenCount((prev) => prev + added);
      }
    }
    prevEventsLengthRef.current = events.length;
  }, [events.length, isNearBottom]);

  const scrollToBottom = () => {
    bottomSentinelRef.current?.scrollIntoView({ behavior: 'smooth' });
    setUnseenCount(0);
  };

  const countStr = String(events.length).padStart(2, '0');
  const countDisplay = run.is_terminal
    ? `${countStr} / ${countStr} EVENTS`
    : `${countStr} EVENTS`;

  return (
    <div className="relative mt-8">
      {/* Timeline Header */}
      <div className="flex items-center justify-between py-3 border-b border-[#1F1F1F]">
        <span className="text-xs font-mono text-[#737373] uppercase tracking-wider">
          EXECUTION LOG
        </span>
        <div className="flex items-center gap-4">
          <button
            type="button"
            onClick={onRefresh}
            disabled={isRefreshing}
            className="text-xs font-mono text-[#737373] hover:text-[#E5E5E5] transition-colors duration-150 focus:outline-none focus:ring-1 focus:ring-[#3B82F6]"
            title="Refresh execution log"
          >
            {isRefreshing ? 'REFRESHING…' : 'REFRESH ⟳'}
          </button>
          <span className="text-xs font-mono text-[#737373] uppercase">
            {countDisplay}
          </span>
        </div>
      </div>

      {/* Warning if any event write failed in backend */}
      {run.failed_event_writes !== undefined && run.failed_event_writes > 0 && (
        <div className="bg-[#1C0000] border-l-2 border-[#EF4444] px-4 py-2 text-xs font-mono text-[#EF4444] my-2">
          Some events could not be recorded ({run.failed_event_writes} write errors reported by backend).
        </div>
      )}

      {/* Main Timeline List with Central Spine */}
      <div className="relative">
        {/* Central Spine: 1px line running full height through centre of 72px index column */}
        <div
          aria-hidden="true"
          className="absolute left-[36px] top-0 bottom-0 w-[1px] bg-[#1F1F1F] pointer-events-none"
        />

        {/* Rows */}
        <div className="divide-y divide-[#1F1F1F]/40">
          {events.map((evt) => (
            <EventRow
              key={evt.seq}
              event={evt}
              isExpanded={expandedSeqs.has(evt.seq)}
              onToggle={() => onToggleExpand(evt.seq)}
              details={cachedDetails.get(evt.seq)}
              isLoadingDetails={expandedSeqs.has(evt.seq) && !cachedDetails.has(evt.seq)}
              maxAttempts={run.max_attempts}
              isNew={newlyArrivedSeqs.has(evt.seq)}
            />
          ))}
        </div>

        {/* Active run waiting row: appears only while active */}
        {!run.is_terminal && (
          <div className="flex items-center py-4 border-b border-[#1F1F1F] relative">
            <div className="w-[72px] shrink-0 flex items-center justify-center relative">
              <span className="text-xs font-mono text-[#737373] select-none pr-3">
                —
              </span>
              <div className="w-[6px] h-[6px] bg-[#3B82F6] animate-pulse z-10" />
            </div>
            <div className="text-sm font-mono text-[#737373] italic">
              Waiting for the next event.
            </div>
          </div>
        )}

        {/* Bottom sentinel for scroll tracking */}
        <div ref={bottomSentinelRef} className="h-1" />
      </div>

      {/* Floating "N new events ↓" button if user scrolled away */}
      {unseenCount > 0 && (
        <div className="fixed bottom-20 right-8 z-30">
          <button
            type="button"
            onClick={scrollToBottom}
            className="px-4 py-2 bg-[#0D0D0D] border border-[#333333] hover:border-[#E5E5E5] text-xs font-mono text-[#E5E5E5] shadow-lg flex items-center gap-2 transition-all duration-150 focus:outline-none focus:ring-2 focus:ring-[#3B82F6]"
          >
            <span>{unseenCount} new {unseenCount === 1 ? 'event' : 'events'}</span>
            <span aria-hidden="true">↓</span>
          </button>
        </div>
      )}
    </div>
  );
};
