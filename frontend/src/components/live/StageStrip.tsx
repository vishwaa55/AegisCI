import React from 'react';
import {
  FUNCTIONAL_STAGES,
  SECURITY_STAGES,
  PipelineStageConfig,
} from '../../utils/statusMapping';
import { TimelineEvent } from '../../types';

interface StageStripProps {
  pipeline: 'functional' | 'security';
  isRunActive: boolean;
  events: TimelineEvent[];
}

type StageStatus = 'complete' | 'active' | 'failed' | 'not_reached';

export const StageStrip: React.FC<StageStripProps> = ({
  pipeline,
  isRunActive,
  events,
}) => {
  const stages: PipelineStageConfig[] =
    pipeline === 'security' ? SECURITY_STAGES : FUNCTIONAL_STAGES;

  const normalizeStageId = (rawStage: string): string => {
    if (pipeline === 'security') {
      if (rawStage === 'attacker') return 'attack';
      if (rawStage === 'defenders') return 'defense';
    }
    return rawStage;
  };

  // Compute status for each stage based on real timeline events
  const stageStatuses: Record<string, StageStatus> = {};

  stages.forEach((stage, idx) => {
    const stageEvents = events.filter((e) => normalizeStageId(e.stage) === stage.id);
    if (stageEvents.length === 0) {
      stageStatuses[stage.id] = 'not_reached';
      return;
    }

    const hasFailure = stageEvents.some(
      (e) => e.status === 'failed' || e.status === 'rejected'
    );
    const hasSubsequentEvents = events.some((e) => {
      const stageIdx = stages.findIndex((s) => s.id === normalizeStageId(e.stage));
      return stageIdx > idx;
    });

    if (hasFailure && !hasSubsequentEvents) {
      stageStatuses[stage.id] = 'failed';
    } else if (hasSubsequentEvents || !isRunActive) {
      stageStatuses[stage.id] = 'complete';
    } else {
      stageStatuses[stage.id] = 'active';
    }
  });

  return (
    <section className="w-full max-w-full min-h-[56px] md:h-[56px] border-b border-line grid grid-cols-2 md:flex md:items-stretch divide-y md:divide-y-0 md:divide-x divide-line" aria-label="Pipeline Stage Progress">
      {stages.map((stage) => {
        const status = stageStatuses[stage.id] || 'not_reached';
        const isReached = status !== 'not_reached';

        return (
          <div
            key={stage.id}
            className="flex-1 min-w-0 px-4 py-3 md:py-0 flex items-center justify-between"
          >
            <div className="flex items-center space-x-2.5">
              {/* Marker: 6px square */}
              {status === 'complete' && (
                <span className="w-[6px] h-[6px] bg-signal-green flex-shrink-0" aria-hidden="true" />
              )}
              {status === 'active' && (
                <span
                  className={`w-[6px] h-[6px] bg-signal-blue flex-shrink-0 ${
                    isRunActive ? 'live-pulse' : ''
                  }`}
                  aria-hidden="true"
                />
              )}
              {status === 'failed' && (
                <span className="w-[6px] h-[6px] bg-signal-red flex-shrink-0" aria-hidden="true" />
              )}
              {status === 'not_reached' && (
                <span className="w-[6px] h-[6px] border border-line-strong flex-shrink-0" aria-hidden="true" />
              )}

              {/* Index & Label */}
              <div className="flex items-baseline space-x-2">
                <span className="telemetry text-text-3 select-none">
                  {stage.index}
                </span>
                <span
                  className={`telemetry select-none ${
                    isReached ? 'text-text font-medium' : 'text-text-3'
                  }`}
                >
                  {stage.label}
                </span>
              </div>
            </div>

            {/* Accessible screen reader status */}
            <span className="sr-only">
              Stage {stage.label}: {status.replace('_', ' ')}
            </span>
          </div>
        );
      })}
    </section>
  );
};
