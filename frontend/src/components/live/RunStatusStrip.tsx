import React, { useEffect, useState, useRef } from 'react';
import { RunDetailResponse } from '../../types';
import { formatStatus, getMarkerClass } from '../../utils/statusMapping';
import { formatLocalTime } from '../../utils/dateTime';
import { runDecryptEffect } from '../../utils/decryptEffect';

interface RunStatusStripProps {
  run: RunDetailResponse;
  runId: string;
  lastEventTime: string | null;
  onBackToStart: () => void;
}

export const RunStatusStrip: React.FC<RunStatusStripProps> = ({
  run,
  runId,
  lastEventTime,
  onBackToStart,
}) => {
  const statusInfo = formatStatus(run.status);
  const [displayedStatus, setDisplayedStatus] = useState<string>(statusInfo.label);
  const prevStatusRef = useRef<string>(run.status);
  const isFirstMount = useRef<boolean>(true);

  useEffect(() => {
    if (isFirstMount.current) {
      isFirstMount.current = false;
      prevStatusRef.current = run.status;
      setDisplayedStatus(statusInfo.label);
      return;
    }

    // Only run decrypt effect if the status really changed
    if (prevStatusRef.current !== run.status) {
      prevStatusRef.current = run.status;
      return runDecryptEffect(statusInfo.label, setDisplayedStatus);
    } else {
      setDisplayedStatus(statusInfo.label);
    }
  }, [run.status, statusInfo.label]);

  const formatTime = (isoStr: string | null | undefined) => formatLocalTime(isoStr);

  const outcomeText = run.is_terminal && run.outcome?.label ? run.outcome.label : '—';

  return (
    <section className="space-y-6">
      {/* Top row: Eyebrow badge + Run ID + Back to Start button */}
      <div className="flex items-center justify-between">
        <div className="flex items-center space-x-3">
          <span className="telemetry px-2 py-0.5 rounded-[2px] bg-surface border border-line-strong text-text-2 select-none">
            RUN
          </span>
          <span className="telemetry text-text-2 font-mono">
            {runId}
          </span>
        </div>

        <button
          type="button"
          onClick={onBackToStart}
          className="telemetry text-text-2 hover:text-text transition-colors duration-150 cursor-pointer bg-transparent border-none p-0 focus:outline-none focus:ring-1 focus:ring-signal-blue"
        >
          ← Start
        </button>
      </div>

      {/* Headline: Repository + Branch */}
      <div className="space-y-1">
        <h1 className="text-[clamp(2.5rem,5vw,4.5rem)] font-bold tracking-[-0.04em] leading-[1.0] text-text">
          <span className="inline-block animate-maskReveal">
            {run.repository}
          </span>
          {run.branch && (
            <span className="ml-4 font-mono font-normal text-[clamp(1.5rem,3vw,2.5rem)] text-text-2 tracking-normal align-middle">
              on {run.branch}
            </span>
          )}
        </h1>
      </div>

      {/* Matrix: 5 cells with 1px top/bottom and vertical dividers */}
      <div className="border-y border-line grid grid-cols-2 md:grid-cols-5 divide-y md:divide-y-0 md:divide-x divide-line">
        {/* Cell 1: Status */}
        <div className="p-4 sm:p-5 space-y-1.5">
          <span className="block telemetry text-text-3">Status</span>
          <div className="flex items-center space-x-2">
            <span
              className={`w-[6px] h-[6px] transition-colors duration-200 ${getMarkerClass(statusInfo.markerColor)}`}
              aria-hidden="true"
            />
            <span className={`text-[15px] font-sans font-medium ${statusInfo.textClass}`}>
              {displayedStatus}
            </span>
          </div>
        </div>

        {/* Cell 2: Pipeline */}
        <div className="p-4 sm:p-5 space-y-1.5">
          <span className="block telemetry text-text-3">Pipeline</span>
          <span className="block text-[15px] text-text font-sans capitalize">
            {run.pipeline}
          </span>
        </div>

        {/* Cell 3: Started */}
        <div className="p-4 sm:p-5 space-y-1.5">
          <span className="block telemetry text-text-3">Started</span>
          <span className="block text-[15px] text-text font-mono">
            {formatTime(run.started_at || run.created_at)}
          </span>
        </div>

        {/* Cell 4: Last event */}
        <div className="p-4 sm:p-5 space-y-1.5">
          <span className="block telemetry text-text-3">Last event</span>
          <span className="block text-[15px] text-text font-mono">
            {formatTime(lastEventTime)}
          </span>
        </div>

        {/* Cell 5: Outcome */}
        <div className="p-4 sm:p-5 space-y-1.5 col-span-2 md:col-span-1">
          <span className="block telemetry text-text-3">Outcome</span>
          <span className="block text-[15px] text-text font-sans">
            {outcomeText}
          </span>
        </div>
      </div>
    </section>
  );
};
