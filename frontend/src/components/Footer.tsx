import React from 'react';
import { HealthResponse } from '../types';

interface FooterProps {
  health: HealthResponse | null;
  healthLoading: boolean;
  healthError: boolean;
  isLiveScreen?: boolean;
  isEscalationsScreen?: boolean;
  isReportScreen?: boolean;
  isTerminal?: boolean;
  isPollingActive?: boolean;
  isPollingError?: boolean;
  lastUpdatedTime?: string | null;
  onRefresh?: () => void;
}

export const Footer: React.FC<FooterProps> = ({
  health,
  healthLoading,
  healthError,
  isLiveScreen = false,
  isEscalationsScreen = false,
  isReportScreen = false,
  isTerminal = false,
  isPollingActive = false,
  isPollingError = false,
  lastUpdatedTime = null,
  onRefresh,
}) => {
  const isConnected = !healthLoading && !healthError && health?.database === 'ok';

  const scrollToTop = () => {
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  if (isEscalationsScreen || isReportScreen) {
    return (
      <footer className="h-[64px] border-t border-line bg-canvas">
        <div className="max-w-[1200px] mx-auto h-full px-6 md:px-10 flex items-center justify-between">
          {/* Left: Updated HH:MM:SS */}
          <span className="telemetry text-text-3 select-none">
            {lastUpdatedTime ? `Updated ${lastUpdatedTime}` : 'AEGISCI'}
          </span>

          {/* Centre: Not polling */}
          <span className="telemetry text-text-3 hidden sm:inline">
            Not polling. Refresh to update.
          </span>

          {/* Right: Refresh and Back to top */}
          <div className="flex items-center space-x-4">
            {onRefresh && (
              <button
                type="button"
                onClick={onRefresh}
                className="telemetry text-text-2 hover:text-text transition-colors duration-150 cursor-pointer bg-transparent border-none p-0 focus:outline-none focus:ring-1 focus:ring-signal-blue"
              >
                Refresh
              </button>
            )}
            <button
              type="button"
              onClick={scrollToTop}
              className="telemetry text-text-2 hover:text-text transition-colors duration-150 cursor-pointer bg-transparent border-none p-0 focus:outline-none focus:ring-1 focus:ring-signal-blue"
            >
              Back to top ↑
            </button>
          </div>
        </div>
      </footer>
    );
  }

  return (
    <footer className="h-[64px] border-t border-line bg-canvas">
      <div className="max-w-[1200px] mx-auto h-full px-6 md:px-10 flex items-center justify-between">
        {/* Left: AEGISCI in mono */}
        <span className="telemetry text-text font-bold tracking-telemetry select-none">
          AEGISCI
        </span>

        {/* Centre: Signal dot and status text */}
        <div className="flex items-center space-x-2">
          {isLiveScreen ? (
            isTerminal ? (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-text-2" />
                <span className="telemetry text-text-2">Final</span>
              </>
            ) : isPollingError ? (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-signal-red" />
                <span className="telemetry text-signal-red">Connection lost</span>
              </>
            ) : isPollingActive ? (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-signal-green live-pulse" />
                <span className="telemetry text-signal-green">Live</span>
              </>
            ) : (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-text-3" />
                <span className="telemetry text-text-3">Idle</span>
              </>
            )
          ) : (
            healthLoading ? (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-line-strong" />
                <span className="telemetry text-text-3">Checking</span>
              </>
            ) : isConnected ? (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-signal-green live-pulse" />
                <span className="telemetry text-signal-green">Backend connected</span>
              </>
            ) : (
              <>
                <span className="w-1.5 h-1.5 rounded-full bg-signal-red" />
                <span className="telemetry text-signal-red">Backend unreachable</span>
              </>
            )
          )}
        </div>

        {/* Right: Updated timestamp and Back to top */}
        <div className="flex items-center space-x-4">
          {isLiveScreen && lastUpdatedTime && (
            <span className="telemetry text-text-3 hidden sm:inline">
              Updated {lastUpdatedTime}
            </span>
          )}
          <button
            type="button"
            onClick={scrollToTop}
            className="telemetry text-text-2 hover:text-text transition-colors duration-150 cursor-pointer bg-transparent border-none p-0 focus:outline-none focus:ring-1 focus:ring-signal-blue"
          >
            Back to top ↑
          </button>
        </div>
      </div>
    </footer>
  );
};
