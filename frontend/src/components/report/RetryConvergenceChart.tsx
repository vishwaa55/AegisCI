import React from 'react';

interface RetryConvergenceChartProps {
  distribution: {
    attempt_1: number;
    attempt_2: number;
    attempt_3: number;
    escalated: number;
    not_recorded: number;
  };
  eligibleCount: number;
  recoveryDisplay: string;
  recoveryNumerator: number;
  recoveryDenominator: number;
}

export const RetryConvergenceChart: React.FC<RetryConvergenceChartProps> = ({
  distribution,
  eligibleCount,
  recoveryDisplay,
}) => {
  if (eligibleCount === 0) {
    return (
      <section aria-label="Retry and convergence analysis" className="max-w-[960px] space-y-3">
        <div className="telemetry text-text-3">RETRY AND CONVERGENCE</div>
        <p className="text-[16px] text-text-2">
          No eligible scenarios converged or escalated in this evaluation.
        </p>
      </section>
    );
  }

  const bars: Array<{
    label: string;
    count: number;
    fill: string;
    stroke: string;
    labelColor: string;
  }> = [
    {
      label: 'ATTEMPT 1',
      count: distribution.attempt_1,
      fill: '#5CB98A',
      stroke: 'none',
      labelColor: '#8C8C8C',
    },
    {
      label: 'ATTEMPT 2',
      count: distribution.attempt_2,
      fill: '#6F9CF0',
      stroke: 'none',
      labelColor: '#8C8C8C',
    },
    {
      label: 'ATTEMPT 3',
      count: distribution.attempt_3,
      fill: '#6F9CF0',
      stroke: 'none',
      labelColor: '#8C8C8C',
    },
    {
      label: 'ESCALATED',
      count: distribution.escalated,
      fill: 'none',
      stroke: '#A3A3A3',
      labelColor: '#8C8C8C',
    },
  ];

  if (distribution.not_recorded > 0) {
    bars.push({
      label: 'NOT RECORDED',
      count: distribution.not_recorded,
      fill: 'none',
      stroke: '#A3A3A3',
      labelColor: '#8C8C8C',
    });
  }

  const maxVal = Math.max(...bars.map((b) => b.count), 1);
  const svgWidth = 720;
  const svgHeight = 190;
  const barWidth = 84;
  const gap = 46;
  const startX = 40;
  const baseY = 148;
  const maxBarH = 104;

  const ariaSummary = bars.map((b) => `${b.label}: ${b.count}`).join(', ');

  return (
    <section aria-label="Retry and convergence analysis" className="max-w-[960px] space-y-4">
      <div className="telemetry text-text-3">RETRY AND CONVERGENCE</div>

      <div className="border border-line bg-surface p-6 overflow-x-auto">
        <svg
          role="img"
          aria-label={`Scenarios by convergence attempt, n = ${eligibleCount}. ${ariaSummary}`}
          viewBox={`0 0 ${svgWidth} ${svgHeight}`}
          className="w-full max-w-[720px] h-auto block"
        >
          <line x1="20" y1={baseY} x2={svgWidth - 20} y2={baseY} stroke="#1F1F1F" strokeWidth="1" />
          {bars.map((bar, idx) => {
            const x = startX + idx * (barWidth + gap);
            const barH = bar.count > 0 ? Math.max(4, Math.round((bar.count / maxVal) * maxBarH)) : 2;
            const y = baseY - barH;
            return (
              <g key={bar.label}>
                <rect
                  x={x}
                  y={y}
                  width={barWidth}
                  height={barH}
                  fill={bar.fill}
                  stroke={bar.stroke}
                  strokeWidth={bar.stroke === 'none' ? 0 : 1.5}
                />
                <text
                  x={x + barWidth / 2}
                  y={y - 8}
                  textAnchor="middle"
                  fill="#F5F5F5"
                  fontFamily="Geist Mono, monospace"
                  fontSize="13"
                  fontWeight="700"
                >
                  {bar.count}
                </text>
                <text
                  x={x + barWidth / 2}
                  y={baseY + 22}
                  textAnchor="middle"
                  fill={bar.labelColor}
                  fontFamily="Geist Mono, monospace"
                  fontSize="11"
                >
                  {bar.label}
                </text>
              </g>
            );
          })}
        </svg>
      </div>

      <div className="space-y-1">
        <p className="text-[16px] text-text-2">
          Scenarios by convergence attempt, n = {eligibleCount}.
        </p>
        <p className="text-[15px] text-text-2 font-mono">
          Retry recovery: {recoveryDisplay} of initially failed scenarios.
        </p>
      </div>
    </section>
  );
};

