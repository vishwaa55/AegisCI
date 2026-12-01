import React, { useState } from 'react';
import type { ReportMetric } from '../../types';

interface MetricSummarySectionProps {
  metrics: ReportMetric[];
}

export const MetricSummarySection: React.FC<MetricSummarySectionProps> = ({ metrics }) => {
  const [openKey, setOpenKey] = useState<string | null>(null);

  if (metrics.length === 0) {
    return null;
  }

  const toggleMetric = (key: string) => {
    setOpenKey((prev) => (prev === key ? null : key));
  };

  // Group metrics in rows of 4 so the disclosure panel appears cleanly beneath the active row
  const rows: ReportMetric[][] = [];
  for (let i = 0; i < metrics.length; i += 4) {
    rows.push(metrics.slice(i, i + 4));
  }

  return (
    <section aria-label="Metric summary" className="space-y-4">
      {rows.map((row, rowIdx) => {
        const activeMetric = row.find((m) => m.key === openKey) || null;
        return (
          <div key={rowIdx} className="space-y-0">
            <div className="border-y border-line grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-line">
              {row.map((metric) => {
                const isOpen = openKey === metric.key;
                return (
                  <div key={metric.key} className="p-5 flex flex-col justify-between space-y-4">
                    <div className="space-y-2">
                      <div className="telemetry text-text-3">{metric.label}</div>
                      <div className="text-[40px] font-bold leading-none tabular-nums text-text">
                        {metric.value_display}
                      </div>
                      <div className="font-mono text-[13px] text-text-2">{metric.sample_display}</div>
                    </div>

                    <div>
                      <button
                        type="button"
                        aria-expanded={isOpen}
                        onClick={() => toggleMetric(metric.key)}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            toggleMetric(metric.key);
                          }
                        }}
                        className="inline-flex items-center gap-1.5 font-mono text-[12px] text-text-2 hover:text-text bg-transparent border-none p-0 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue"
                      >
                        <span>Definition</span>
                        <span
                          aria-hidden="true"
                          className={`inline-block transition-transform duration-200 ${
                            isOpen ? 'rotate-90' : ''
                          }`}
                        >
                          ↗
                        </span>
                      </button>
                    </div>
                  </div>
                );
              })}
            </div>

            {activeMetric && (
              <div className="bg-surface border-x border-b border-line p-6 md:p-8 motion-safe:animate-[fadeIn_200ms_cubic-bezier(0.16,1,0.3,1)_forwards]">
                <dl className="divide-y divide-line">
                  <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <dt className="telemetry text-text-3">Definition</dt>
                    <dd className="md:col-span-2 text-[16px] text-text-2">{activeMetric.definition}</dd>
                  </div>
                  <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <dt className="telemetry text-text-3">Calculation</dt>
                    <dd className="md:col-span-2 font-mono text-[13px] text-text">{activeMetric.calculation}</dd>
                  </div>
                  <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <dt className="telemetry text-text-3">Numerator</dt>
                    <dd className="md:col-span-2 font-mono text-[13px] text-text">{activeMetric.numerator}</dd>
                  </div>
                  <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <dt className="telemetry text-text-3">Denominator</dt>
                    <dd className="md:col-span-2 font-mono text-[13px] text-text">{activeMetric.denominator}</dd>
                  </div>
                  <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <dt className="telemetry text-text-3">Eligible records</dt>
                    <dd className="md:col-span-2 font-mono text-[13px] text-text">{activeMetric.eligible_records}</dd>
                  </div>
                  <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <dt className="telemetry text-text-3">Excluded records</dt>
                    <dd className="md:col-span-2 font-mono text-[13px] text-text">{activeMetric.excluded_records}</dd>
                  </div>
                  {activeMetric.exclusion_reasons.length > 0 && (
                    <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                      <dt className="telemetry text-text-3">Exclusion reasons</dt>
                      <dd className="md:col-span-2 text-[16px] text-text-2">
                        {activeMetric.exclusion_reasons.join('; ')}
                      </dd>
                    </div>
                  )}
                  <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                    <dt className="telemetry text-text-3">Evaluation identifier</dt>
                    <dd className="md:col-span-2 font-mono text-[13px] text-text">{activeMetric.evaluation_id}</dd>
                  </div>
                </dl>
              </div>
            )}
          </div>
        );
      })}
    </section>
  );
};

