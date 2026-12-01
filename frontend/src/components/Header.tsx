import React from 'react';
import { HealthResponse } from '../types';
import { ROUTE_CONFIG } from '../config/routes';

interface HeaderProps {
  health: HealthResponse | null;
  healthLoading: boolean;
  healthError: boolean;
  onRetryHealth: () => void;
  activeScreen: 'start' | 'live' | 'escalations' | 'report';
  currentRunId?: string | null;
  onNavigate: (screen: 'start' | 'live' | 'escalations' | 'report') => void;
}

export const Header: React.FC<HeaderProps> = ({
  health,
  healthLoading,
  healthError,
  onRetryHealth,
  activeScreen,
  currentRunId,
  onNavigate,
}) => {
  const isConnected = !healthLoading && !healthError && health?.database === 'ok';

  const handleNavClick = (e: React.MouseEvent, screen: 'start' | 'live' | 'escalations' | 'report') => {
    e.preventDefault();
    onNavigate(screen);
  };

  return (
    <header className="fixed top-0 left-0 right-0 h-[72px] bg-canvas/95 backdrop-blur z-50 border-b border-line">
      <div className="max-w-[1200px] mx-auto h-full px-6 md:px-10 flex items-center justify-between">
        {/* Left: CSS Square Mark + Wordmark + Navigation text links */}
        <div className="flex items-center space-x-6">
          <div className="flex items-center space-x-3">
            <div
              className="w-[18px] h-[18px] border border-text flex items-center justify-center select-none"
              aria-hidden="true"
            >
              <div className="w-[6px] h-[6px] bg-text" />
            </div>
            <span className="font-sans font-bold text-[18px] text-text tracking-tight select-none">
              AegisCI
            </span>
          </div>

          {/* Navigation text links: Start & Live execution */}
          <nav className="flex items-center space-x-6" aria-label="Main Navigation">
            {ROUTE_CONFIG.map((route) => {
              const isActive = activeScreen === route.id;
              const linkUrl =
                route.id === 'escalations' || route.id === 'report'
                  ? route.path
                  : currentRunId
                  ? `${route.path === '/' ? '' : route.path}?run=${encodeURIComponent(currentRunId)}`
                  : route.path === '/'
                  ? '/'
                  : route.path;

              return (
                <a
                  key={route.id}
                  href={linkUrl || '/'}
                  onClick={(e) => handleNavClick(e, route.id)}
                  className={`relative text-[14px] font-sans transition-colors duration-150 rounded-[2px] focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-canvas ${
                    isActive
                      ? 'text-text font-medium'
                      : 'text-text-2 hover:text-text'
                  }`}
                  aria-current={isActive ? 'page' : undefined}
                >
                  {route.label}
                  {isActive && (
                    <span
                      className="absolute -bottom-[6px] left-0 right-0 h-[1px] bg-text pointer-events-none"
                      aria-hidden="true"
                    />
                  )}
                </a>
              );
            })}
          </nav>
        </div>

        {/* Right: Backend Status from GET /api/health */}
        <div className="flex items-center space-x-2">
          {healthLoading ? (
            <div className="flex items-center">
              <span className="w-2 h-2 rounded-full bg-line-strong mr-2" />
              <span className="telemetry text-text-3">Checking</span>
            </div>
          ) : isConnected ? (
            <div className="flex items-center">
              <span className="w-2 h-2 rounded-full bg-signal-green live-pulse mr-2" />
              <span className="telemetry text-signal-green">Backend connected</span>
            </div>
          ) : (
            <div className="flex items-center space-x-2">
              <span className="w-2 h-2 rounded-full bg-signal-red mr-2" />
              <span className="telemetry text-signal-red">Backend unreachable</span>
              <button
                type="button"
                onClick={onRetryHealth}
                className="telemetry text-text-2 hover:text-text underline cursor-pointer ml-2 bg-transparent border-none p-0"
              >
                Retry
              </button>
            </div>
          )}
        </div>
      </div>
    </header>
  );
};
