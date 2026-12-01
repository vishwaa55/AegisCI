import React, { useState, useEffect } from 'react';
import { api } from '../api/client';
import { ValidationSuccessResponse, MonitorState } from '../types';

interface RunActionsProps {
  validationData: ValidationSuccessResponse | null;
  onRunSuccess: (runId: string) => void;
}

export const RunActions: React.FC<RunActionsProps> = ({
  validationData,
  onRunSuccess,
}) => {
  const [pipeline, setPipeline] = useState<'functional' | 'security'>('functional');
  const [isStartingRun, setIsStartingRun] = useState<boolean>(false);
  const [runSuccessMessage, setRunSuccessMessage] = useState<string | null>(null);
  const [runErrorMessage, setRunErrorMessage] = useState<string | null>(null);

  const [monitor, setMonitor] = useState<MonitorState | null>(null);
  const [isUpdatingMonitor, setIsUpdatingMonitor] = useState<boolean>(false);
  const [monitorError, setMonitorError] = useState<string | null>(null);

  const isValidated = Boolean(validationData && validationData.accessible && validationData.branch_exists);

  const targetBranch = validationData?.branch || 'main';

  // When validationData changes, fetch monitor state for this repo/branch
  useEffect(() => {
    if (isValidated && validationData) {
      api.getMonitor(validationData.repository, targetBranch)
        .then((m) => {
          setMonitor(m);
          setMonitorError(null);
        })
        .catch(() => {
          setMonitor(null);
        });
    } else {
      setMonitor(null);
      setRunSuccessMessage(null);
      setRunErrorMessage(null);
      setMonitorError(null);
    }
  }, [isValidated, validationData, targetBranch]);

  const handleStartRun = async () => {
    if (!validationData || !isValidated || isStartingRun) return;

    setIsStartingRun(true);
    setRunSuccessMessage(null);
    setRunErrorMessage(null);

    try {
      const res = await api.startRun(validationData.repository, targetBranch, pipeline);
      setRunSuccessMessage(`Run ${res.run_id} started.`);
      onRunSuccess(res.run_id);
    } catch (err: any) {
      setRunErrorMessage(err.message || 'Failed to start run.');
    } finally {
      setIsStartingRun(false);
    }
  };

  const handleToggleWatch = async () => {
    if (!validationData || !isValidated || isUpdatingMonitor) return;

    setIsUpdatingMonitor(true);
    setMonitorError(null);

    const willEnable = !monitor?.enabled;
    try {
      const updated = await api.updateMonitor(validationData.repository, targetBranch, willEnable);
      setMonitor(updated);
      if (updated.status === 'failed' && updated.last_error) {
        setMonitorError(updated.last_error);
      }
    } catch (err: any) {
      setMonitorError(err.message || 'Failed to update monitor.');
    } finally {
      setIsUpdatingMonitor(false);
    }
  };

  return (
    <section className="bg-surface border border-line grid grid-cols-1 md:grid-cols-2">
      {/* 01: Run now */}
      <div className="p-6 sm:p-8 flex flex-col justify-between space-y-6">
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <span className="telemetry text-text-3">01</span>
            <span className="telemetry text-text-3">Immediate</span>
          </div>

          <div className="space-y-1">
            <h2 className="text-[24px] font-semibold tracking-[-0.02em] text-text">
              Run now
            </h2>
            <p className="text-[16px] text-text-2">
              Start a remediation run on the validated branch.
            </p>
          </div>

          {/* Remediation Type Segmented Control */}
          <div className="space-y-2 pt-2">
            <span className="block telemetry text-text-3">Remediation type</span>
            <div className="inline-flex p-1 bg-raised rounded-[4px] border border-line">
              <button
                type="button"
                onClick={() => setPipeline('functional')}
                className={`px-3 py-1.5 telemetry rounded-[2px] transition-colors duration-150 cursor-pointer ${
                  pipeline === 'functional'
                    ? 'bg-line-strong text-text font-medium'
                    : 'text-text-2 hover:text-text'
                }`}
              >
                functional
              </button>
              <button
                type="button"
                onClick={() => setPipeline('security')}
                className={`px-3 py-1.5 telemetry rounded-[2px] transition-colors duration-150 cursor-pointer ${
                  pipeline === 'security'
                    ? 'bg-line-strong text-text font-medium'
                    : 'text-text-2 hover:text-text'
                }`}
              >
                security
              </button>
            </div>
          </div>
        </div>

        <div className="space-y-3 pt-4">
          <button
            type="button"
            onClick={handleStartRun}
            disabled={!isValidated || isStartingRun}
            className="rounded-full bg-action text-action-text font-medium text-[14px] px-6 py-2.5 hover:bg-text-2 transition-colors duration-150 cursor-pointer disabled:opacity-30 disabled:cursor-not-allowed"
          >
            {isStartingRun ? 'Starting' : 'Start run'}
          </button>

          {runSuccessMessage && (
            <p className="telemetry text-signal-green text-[11px]">{runSuccessMessage}</p>
          )}

          {runErrorMessage && (
            <p className="telemetry text-signal-red text-[11px]">{runErrorMessage}</p>
          )}
        </div>
      </div>

      {/* 02: Watch next push */}
      <div className="p-6 sm:p-8 flex flex-col justify-between space-y-6 border-t md:border-t-0 md:border-l border-line">
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <span className="telemetry text-text-3">02</span>
            <span className="telemetry text-text-3">Push event</span>
          </div>

          <div className="space-y-1">
            <h2 className="text-[24px] font-semibold tracking-[-0.02em] text-text">
              Watch next push
            </h2>
            <p className="text-[16px] text-text-2">
              Watch this branch for new pushes.
            </p>
          </div>

          {/* Status Line */}
          <div className="pt-2">
            <span className="block telemetry text-text-3 mb-2">Monitor state</span>
            {monitor?.enabled && monitor?.status === 'active' ? (
              <div className="flex items-center">
                <span className="w-2 h-2 rounded-full bg-signal-green mr-2" />
                <span className="telemetry text-signal-green">
                  Watching {validationData?.repository}@{monitor.branch}
                </span>
              </div>
            ) : monitorError || (monitor?.status === 'failed' && monitor?.last_error) ? (
              <div className="telemetry text-signal-red">
                Registration failed: {monitorError || monitor?.last_error}
              </div>
            ) : (
              <div className="telemetry text-text-3">Not watching</div>
            )}
          </div>
        </div>

        <div className="space-y-3 pt-4">
          <button
            type="button"
            onClick={handleToggleWatch}
            disabled={!isValidated || isUpdatingMonitor}
            className="rounded-[4px] bg-raised hover:bg-line-strong text-text border border-line text-[14px] telemetry px-5 py-2.5 transition-colors duration-150 cursor-pointer disabled:opacity-30 disabled:cursor-not-allowed"
          >
            {isUpdatingMonitor
              ? 'Updating'
              : monitor?.enabled
              ? 'Stop watching'
              : 'Start watching'}
          </button>
        </div>
      </div>
    </section>
  );
};
