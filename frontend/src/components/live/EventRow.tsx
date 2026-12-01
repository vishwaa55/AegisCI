import React from 'react';
import type { TimelineEvent, EventDetail } from '../../types';
import {
  formatUserFriendlyEventTitle,
  getStatusColor,
  getStatusDisplay,
} from '../../utils/statusMapping';
import { formatLocalTime, parseUtcTimestamp } from '../../utils/dateTime';
import { EventDetails } from './EventDetails';

interface EventRowProps {
  event: TimelineEvent;
  isExpanded: boolean;
  onToggle: () => void;
  details?: EventDetail | null;
  isLoadingDetails?: boolean;
  maxAttempts?: number | null;
  isNew?: boolean;
}

export const EventRow: React.FC<EventRowProps> = ({
  event,
  isExpanded,
  onToggle,
  details,
  isLoadingDetails = false,
  maxAttempts,
  isNew = false,
}) => {
  // Format timestamp using shared browser-local UTC parser
  const formatTime = (isoString?: string | null): { time: string; full: string } => {
    const d = parseUtcTimestamp(isoString);
    if (!d) return { time: '—', full: '' };
    return {
      time: formatLocalTime(isoString),
      full: d.toISOString(),
    };
  };

  const displayTitle = formatUserFriendlyEventTitle(
    event.event_type,
    event.agent,
    event.status,
    event.title
  );

  const { time, full: fullDate } = formatTime(event.created_at);

  // Category label with attempt formatting
  const buildCategoryLabel = (): string => {
    const parts: string[] = [];

    // Stage or type
    if (event.stage) {
      parts.push(event.stage.toUpperCase().replace(/_/g, ' '));
    } else if (event.event_type) {
      parts.push(event.event_type.toUpperCase().replace(/_/g, ' '));
    }

    // Attempt or round
    if (event.attempt !== undefined && event.attempt !== null) {
      const padAttempt = String(event.attempt).padStart(2, '0');
      if (maxAttempts && maxAttempts > 0) {
        const padMax = String(maxAttempts).padStart(2, '0');
        parts.push(`ATTEMPT ${padAttempt} OF ${padMax}`);
      } else {
        parts.push(`ATTEMPT ${padAttempt}`);
      }
    } else if (event.round !== undefined && event.round !== null) {
      const padRound = String(event.round).padStart(2, '0');
      parts.push(`ROUND ${padRound}`);
    }

    return parts.join(' · ');
  };

  const categoryLabel = buildCategoryLabel();

  // Status styling
  const statusDisplay = event.status ? getStatusDisplay(event.status) : '';
  const statusColor = event.status ? getStatusColor(event.status) : 'text-[#737373]';

  // Marker color: green for passed/approved/completed, red for failed/rejected, blue for running/proposed/started, neutral for escalated/other
  const getMarkerColor = (): string => {
    const s = (event.status || '').toLowerCase();
    const t = (event.event_type || '').toLowerCase();

    if (
      s === 'passed' ||
      s === 'approved' ||
      s === 'completed' ||
      s === 'success' ||
      t.includes('completed') ||
      t.includes('passed')
    ) {
      return 'bg-[#22C55E]';
    }
    if (
      s === 'failed' ||
      s === 'rejected' ||
      s === 'error' ||
      t.includes('failed') ||
      t.includes('rejected')
    ) {
      return 'bg-[#EF4444]';
    }
    if (
      s === 'running' ||
      s === 'proposed' ||
      s === 'started' ||
      t.includes('started') ||
      t.includes('retry')
    ) {
      return 'bg-[#3B82F6]';
    }
    return 'bg-[#A3A3A3]';
  };

  // Special divider row for retry_started
  const isRetryDivider = event.event_type === 'retry_started';

  const handleKeyDown = (e: React.KeyboardEvent) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onToggle();
    }
  };

  const effectivePatch = details?.details?.diff || details?.details?.patch || details?.diff || details?.patch;

  return (
    <div
      className={`group relative transition-colors duration-200 border-b border-[#1F1F1F] ${
        isExpanded ? 'bg-[#0A0A0A]' : 'hover:bg-[#0D0D0D]'
      } ${
        isNew
          ? 'motion-safe:animate-[fadeInUp_200ms_ease-out_forwards]'
          : ''
      }`}
      style={{ contentVisibility: 'auto' }}
    >
      {/* If this is a retry divider row, display top divider marker */}
      {isRetryDivider && (
        <div className="w-full border-t border-[#333333] pt-3 pb-2 px-6 sm:px-8 bg-[#080808]">
          <div className="flex items-center gap-2">
            <span className="w-1.5 h-1.5 bg-[#3B82F6]" />
            <span className="text-xs font-mono font-medium text-[#A3A3A3] uppercase tracking-wider">
              {categoryLabel.includes('ATTEMPT')
                ? `RETRY · ${categoryLabel.split(' · ').find((p) => p.startsWith('ATTEMPT')) || 'ATTEMPT'}`
                : `RETRY · ATTEMPT ${String(event.attempt || 2).padStart(2, '0')}`}
            </span>
          </div>
          {event.summary && (
            <p className="text-xs text-[#737373] mt-1 pl-3.5 select-text">
              {event.summary}
            </p>
          )}
        </div>
      )}

      {/* Main Collapsed Row Button */}
      <div
        role="button"
        tabIndex={0}
        aria-expanded={isExpanded}
        onClick={onToggle}
        onKeyDown={handleKeyDown}
        className="w-full text-left py-4 pr-6 sm:pr-8 pl-0 flex items-start cursor-pointer focus:outline-none focus:ring-2 focus:ring-[#3B82F6] focus:ring-offset-2 focus:ring-offset-[#050505]"
      >
        {/* Left Column: 72px wide column containing seq index and spine marker */}
        <div className="w-[72px] shrink-0 flex items-center justify-center relative self-stretch">
          {/* Index */}
          <span className="text-xs font-mono text-[#737373] select-none pr-3">
            {String(event.seq).padStart(3, '0')}
          </span>
          {/* Square marker sitting directly on spine */}
          <div
            className={`w-[6px] h-[6px] ${getMarkerColor()} shrink-0 transition-colors duration-200 z-10`}
          />
        </div>

        {/* Center: Category, Title, Summary */}
        <div className="flex-1 min-w-0 pr-4">
          <div className="text-[11px] font-mono text-[#737373] uppercase tracking-wider truncate mb-1">
            {categoryLabel}
          </div>
          <h3 className="text-lg text-[#E5E5E5] font-normal tracking-tight truncate">
            {displayTitle}
          </h3>
          {event.summary && (
            <p className="text-sm text-[#A3A3A3] line-clamp-2 mt-1 leading-snug select-text">
              {event.summary}
            </p>
          )}
        </div>

        {/* Right: Status, Agent Pill, Timestamp, Arrow */}
        <div className="shrink-0 flex items-center gap-3 sm:gap-4 self-center">
          {event.status && (
            <span
              className={`text-xs font-mono uppercase tracking-wider ${statusColor}`}
            >
              {statusDisplay}
            </span>
          )}

          {event.agent && (
            <span className="hidden md:inline-flex px-2 py-0.5 border border-[#333333] rounded-[4px] text-[11px] font-mono text-[#A3A3A3] select-none">
              {event.agent}
            </span>
          )}

          <time
            dateTime={fullDate}
            title={fullDate}
            className="text-xs font-mono text-[#737373] whitespace-nowrap"
          >
            {time}
          </time>

          <span
            className={`text-sm text-[#A3A3A3] transition-transform duration-200 inline-block group-hover:translate-x-[3px] ${
              isExpanded ? 'rotate-90 !translate-x-0' : ''
            }`}
            aria-hidden="true"
          >
            ↗
          </span>
        </div>
      </div>

      {/* Expanded Details Panel */}
      {isExpanded && (
        <div className="pl-[72px] pr-6 sm:pr-8 pb-6">
          {isLoadingDetails ? (
            <div className="bg-[#0D0D0D] border border-[#1F1F1F] p-6 text-xs font-mono text-[#737373]">
              Loading event details...
            </div>
          ) : details ? (
            <EventDetails
              details={details}
              patch={effectivePatch}
              patchTruncated={details.truncated}
            />
          ) : (
            <div className="bg-[#0D0D0D] border border-[#1F1F1F] p-6 text-xs font-mono text-[#737373]">
              No additional details recorded for this step.
            </div>
          )}
        </div>
      )}
    </div>
  );
};
