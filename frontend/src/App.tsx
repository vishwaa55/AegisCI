import React, { useEffect, useState, useCallback } from 'react';
import { Header } from './components/Header';
import { TelemetryRail } from './components/TelemetryRail';
import { Intro } from './components/Intro';
import { RepositoryPanel } from './components/RepositoryPanel';
import { RunActions } from './components/RunActions';
import { RecentRuns } from './components/RecentRuns';
import { Footer } from './components/Footer';
import { LiveExecutionView } from './components/live/LiveExecutionView';
import { EscalationsListView } from './components/escalations/EscalationsListView';
import { EscalationDetailView } from './components/escalations/EscalationDetailView';
import { ReportView } from './components/report/ReportView';
import { api } from './api/client';
import { HealthResponse, ValidationSuccessResponse } from './types';

export const App: React.FC = () => {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthLoading, setHealthLoading] = useState<boolean>(true);
  const [healthError, setHealthError] = useState<boolean>(false);

  // Routing state
  const [activeScreen, setActiveScreen] = useState<'start' | 'live' | 'escalations' | 'report'>('start');
  const [currentRunId, setCurrentRunId] = useState<string | null>(null);
  const [currentIncidentId, setCurrentIncidentId] = useState<string | null>(null);

  // Live Screen Footer State
  const [liveFooterState, setLiveFooterState] = useState<{
    isLiveScreen: boolean;
    isTerminal: boolean;
    isPollingActive: boolean;
    isPollingError: boolean;
    lastUpdatedTime: string | null;
  }>({
    isLiveScreen: false,
    isTerminal: false,
    isPollingActive: false,
    isPollingError: false,
    lastUpdatedTime: null,
  });

  // Escalations / Report Footer State
  const [staticFooterState, setStaticFooterState] = useState<{
    lastUpdatedTime: string | null;
    onRefresh?: () => void;
  }>({
    lastUpdatedTime: null,
  });

  // Start Screen state
  const [repositoryInput, setRepositoryInput] = useState<string>('');
  const [branchInput, setBranchInput] = useState<string>('');
  const [validationData, setValidationData] = useState<ValidationSuccessResponse | null>(null);
  const [recentRunsTrigger, setRecentRunsTrigger] = useState<number>(0);

  // Sync state with URL location
  const syncLocation = useCallback(() => {
    const pathname = window.location.pathname;
    const params = new URLSearchParams(window.location.search);

    if (pathname.startsWith('/report')) {
      setActiveScreen('report');
    } else if (pathname.startsWith('/escalations')) {
      setActiveScreen('escalations');
      setCurrentIncidentId(params.get('incident'));
    } else if (pathname.startsWith('/live')) {
      setActiveScreen('live');
      setCurrentRunId(params.get('run'));
    } else {
      setActiveScreen('start');
      setCurrentRunId(params.get('run'));
    }
  }, []);

  useEffect(() => {
    syncLocation();
    window.addEventListener('popstate', syncLocation);
    return () => window.removeEventListener('popstate', syncLocation);
  }, [syncLocation]);

  const navigateTo = (screen: 'start' | 'live' | 'escalations' | 'report', targetId?: string | null) => {
    const url = new URL(window.location.href);

    if (screen === 'report') {
      url.pathname = '/report';
      url.search = '';
    } else if (screen === 'escalations') {
      url.pathname = '/escalations';
      url.search = '';
      if (targetId) {
        url.searchParams.set('incident', targetId);
      }
    } else {
      url.pathname = screen === 'live' ? '/live' : '/';
      url.search = '';
      const runToUse = targetId !== undefined ? targetId : currentRunId;
      if (runToUse) {
        url.searchParams.set('run', runToUse);
      }
    }

    window.history.pushState({}, '', url.toString());
    syncLocation();
  };

  const openIncidentFromList = (incidentId: string) => {
    const url = new URL(window.location.href);
    url.pathname = '/escalations';
    url.searchParams.set('incident', incidentId);
    window.history.pushState({}, '', url.toString());
    syncLocation();
  };

  const backToEscalationsList = () => {
    const url = new URL(window.location.href);
    url.pathname = '/escalations';
    url.searchParams.delete('incident');
    window.history.pushState({}, '', url.toString());
    syncLocation();
  };

  const fetchHealth = useCallback(async () => {
    setHealthLoading(true);
    setHealthError(false);
    try {
      const data = await api.getHealth();
      setHealth(data);
    } catch {
      setHealth(null);
      setHealthError(true);
    } finally {
      setHealthLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchHealth();
    const interval = setInterval(fetchHealth, 10000);
    return () => clearInterval(interval);
  }, [fetchHealth]);

  const handleRunSuccess = (runId?: string) => {
    if (runId) {
      setCurrentRunId(runId);
    }
    setRecentRunsTrigger((prev) => prev + 1);
  };

  return (
    <div className="min-h-screen bg-canvas text-text flex flex-col font-sans selection:bg-signal-blue selection:text-canvas overflow-x-hidden">
      {/* 1. Header (72px, fixed) */}
      <Header
        health={health}
        healthLoading={healthLoading}
        healthError={healthError}
        onRetryHealth={fetchHealth}
        activeScreen={activeScreen}
        currentRunId={currentRunId}
        onNavigate={(screen) => navigateTo(screen)}
      />

      {/* Passive Left Telemetry Rail (hidden below 1024px) */}
      <TelemetryRail />

      {/* Main Container */}
      <main className="flex-1 min-w-0 w-full max-w-[1200px] mx-auto px-6 md:px-10 pt-[72px] pb-16 space-y-10">
        {activeScreen === 'report' ? (
          <ReportView
            onNavigateToRun={(runId) => navigateTo('live', runId)}
            onNavigateToEscalation={(incidentId) => navigateTo('escalations', incidentId)}
            onUpdateFooterState={setStaticFooterState}
          />
        ) : activeScreen === 'escalations' ? (
          currentIncidentId ? (
            <EscalationDetailView
              incidentId={currentIncidentId}
              onBackToList={backToEscalationsList}
              onOpenInLive={(runId) => navigateTo('live', runId)}
              onUpdateFooterState={setStaticFooterState}
            />
          ) : (
            <EscalationsListView
              onOpenIncident={openIncidentFromList}
              onNavigateToStart={() => navigateTo('start')}
              onUpdateFooterState={setStaticFooterState}
            />
          )
        ) : activeScreen === 'live' ? (
          <LiveExecutionView
            runId={currentRunId}
            onNavigateToStart={() => navigateTo('start')}
            onUpdateFooterState={setLiveFooterState}
          />
        ) : (
          <>
            {/* 2. Intro */}
            <Intro />

            {/* 3. Repository */}
            <RepositoryPanel
              repositoryInput={repositoryInput}
              branchInput={branchInput}
              onRepositoryChange={setRepositoryInput}
              onBranchChange={setBranchInput}
              validationData={validationData}
              onValidationComplete={setValidationData}
            />

            {/* 4. Run actions */}
            <RunActions
              validationData={validationData}
              onRunSuccess={handleRunSuccess}
            />

            {/* 5. Recent runs */}
            <RecentRuns
              refreshTrigger={recentRunsTrigger}
              onNavigateToLive={(runId) => navigateTo('live', runId)}
            />
          </>
        )}
      </main>

      {/* 6. Footer (64px) */}
      <Footer
        health={health}
        healthLoading={healthLoading}
        healthError={healthError}
        isLiveScreen={activeScreen === 'live'}
        isEscalationsScreen={activeScreen === 'escalations'}
        isReportScreen={activeScreen === 'report'}
        isTerminal={liveFooterState.isTerminal}
        isPollingActive={liveFooterState.isPollingActive}
        isPollingError={liveFooterState.isPollingError}
        lastUpdatedTime={
          activeScreen === 'escalations' || activeScreen === 'report'
            ? staticFooterState.lastUpdatedTime
            : liveFooterState.lastUpdatedTime
        }
        onRefresh={
          activeScreen === 'escalations' || activeScreen === 'report'
            ? staticFooterState.onRefresh
            : undefined
        }
      />
    </div>
  );
};

export default App;
