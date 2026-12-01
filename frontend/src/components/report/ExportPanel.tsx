import React, { useEffect, useRef, useState } from 'react';
import { api } from '../../api/client';

interface ExportPanelProps {
  evaluationId: string;
  scopeLabel: string;
  totalScenarios: number;
  eligibleScenarios: number;
}

export const ExportPanel: React.FC<ExportPanelProps> = ({
  evaluationId,
  scopeLabel,
  totalScenarios,
  eligibleScenarios,
}) => {
  const [status, setStatus] = useState<'idle' | 'generating' | 'generated' | 'failed' | 'changed'>('idle');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const activeEvalRef = useRef<string>(evaluationId);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (activeEvalRef.current !== evaluationId) {
      if (status === 'generating' && abortRef.current) {
        abortRef.current.abort();
        setStatus('changed');
      } else {
        setStatus('idle');
      }
      setErrorMessage(null);
      activeEvalRef.current = evaluationId;
    }
  }, [evaluationId, status]);

  const handleExport = async () => {
    if (status === 'generating' || eligibleScenarios <= 0) return;

    const targetEval = evaluationId;
    if (abortRef.current) abortRef.current.abort();
    abortRef.current = new AbortController();

    setStatus('generating');
    setErrorMessage(null);

    try {
      const blob = await api.fetchReportPdf(targetEval, abortRef.current.signal);

      // Discard if evaluation changed while generating
      if (activeEvalRef.current !== targetEval) {
        setStatus('changed');
        return;
      }

      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegis-report-${targetEval}.pdf`;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);

      setStatus('generated');
    } catch (err: any) {
      if (err.name === 'AbortError' || activeEvalRef.current !== targetEval) {
        setStatus('changed');
        return;
      }
      setStatus('failed');
      setErrorMessage(err.message || 'Could not generate the PDF.');
    }
  };

  return (
    <section aria-label="Export report" className="max-w-[960px] border-y border-line py-8 space-y-4">
      <div className="telemetry text-text-3">EXPORT</div>

      {eligibleScenarios <= 0 ? (
        <p className="text-[16px] text-text-2">
          Export is unavailable: this scope has no eligible records.
        </p>
      ) : (
        <p className="text-[16px] text-text-2">
          Creates a PDF of this evaluation: {scopeLabel}, {totalScenarios} scenarios, {eligibleScenarios} eligible, metric definitions and limitations.
        </p>
      )}

      <div className="flex flex-wrap items-center gap-4 pt-1">
        <button
          type="button"
          onClick={handleExport}
          disabled={eligibleScenarios <= 0 || status === 'generating'}
          className="bg-action text-canvas font-sans text-[14px] font-medium px-5 py-2.5 rounded-none disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-canvas"
        >
          {status === 'generating' ? 'Generating PDF.' : 'Export PDF'}
        </button>

        {status === 'generated' && (
          <span className="font-mono text-[13px] text-signal-green">PDF generated.</span>
        )}

        {status === 'changed' && (
          <span className="font-mono text-[13px] text-text-2">
            The evaluation changed. Export again.
          </span>
        )}

        {status === 'failed' && (
          <div className="flex items-center gap-3">
            <span className="w-2 h-2 rounded-full bg-signal-red shrink-0" />
            <span className="font-mono text-[13px] text-signal-red">
              {errorMessage || 'Could not generate the PDF.'}
            </span>
            <button
              type="button"
              onClick={handleExport}
              className="font-mono text-[13px] text-text underline bg-transparent border-none p-0 cursor-pointer"
            >
              Retry
            </button>
          </div>
        )}
      </div>
    </section>
  );
};

