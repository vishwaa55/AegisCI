import React, { useState } from 'react';
import type { EventDetail } from '../../types';

interface ValidationBlockProps {
  details: EventDetail;
}

export const ValidationBlock: React.FC<ValidationBlockProps> = ({ details }) => {
  const [showFullOutput, setShowFullOutput] = useState(false);

  // Extract nested or top-level details dictionary
  const payload: Record<string, any> = details.details || details || {};

  // Four numerals matrix
  const testsRun = payload.tests_run;
  const testsPassed = payload.tests_passed;
  const testsFailed = payload.tests_failed;
  const testsSkipped = payload.tests_skipped;

  const hasTestCounts =
    testsRun !== undefined ||
    testsPassed !== undefined ||
    testsFailed !== undefined ||
    testsSkipped !== undefined;

  // Security requirements
  const requirements = payload.validation_requirements || payload.requirements;
  const reqEntries = requirements ? Object.entries(requirements) : [];

  // Overall validation line
  // Note: validated must be strictly true from backend
  const isValidated = payload.validated === true;
  const validationReason = payload.validation_reason;

  // Judge decision
  const judgeDecision = payload.judge_decision;

  // Test output
  const testOutput = payload.test_output || payload.raw_output;
  const testOutputLines: string[] = testOutput ? String(testOutput).trim().split('\n') : [];
  // Show last 200 lines
  const displayLines = showFullOutput
    ? testOutputLines
    : testOutputLines.slice(-200);

  // If there is no validation evidence at all, don't render an empty card
  if (
    !hasTestCounts &&
    reqEntries.length === 0 &&
    payload.validated === undefined &&
    !judgeDecision &&
    !testOutput
  ) {
    return null;
  }

  const formatRequirementName = (key: string): string => {
    switch (key) {
      case 'patch_applied':
        return 'Patch application';
      case 'unit_tests':
      case 'unit_tests_passed':
        return 'Unit and regression tests';
      case 'targeted_semgrep_validation':
      case 'semgrep_cleared':
        return 'Targeted Semgrep check';
      case 'attacker_retest':
      case 'attacker_retest_passed':
        return 'Attacker exploit retest';
      case 'sandbox_cleanup':
      case 'cleanup_verified':
        return 'Sandbox cleanup verification';
      default:
        return key.replace(/_/g, ' ');
    }
  };

  return (
    <div className="space-y-6 pt-4 border-t border-[#1F1F1F]">
      <div className="text-xs font-mono text-[#737373] uppercase tracking-wider">
        Validation Evidence
      </div>

      {/* 4 Numerals Matrix */}
      {hasTestCounts && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4 py-3 border-y border-[#1F1F1F]">
          <div>
            <div className="text-[11px] font-mono text-[#737373] uppercase">Run</div>
            <div className="text-[40px] font-light leading-none text-[#E5E5E5] tabular-nums mt-1">
              {testsRun !== undefined ? testsRun : '—'}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-mono text-[#737373] uppercase">Passed</div>
            <div className="text-[40px] font-light leading-none text-[#22C55E] tabular-nums mt-1">
              {testsPassed !== undefined ? testsPassed : '—'}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-mono text-[#737373] uppercase">Failed</div>
            <div className="text-[40px] font-light leading-none text-[#EF4444] tabular-nums mt-1">
              {testsFailed !== undefined ? testsFailed : '—'}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-mono text-[#737373] uppercase">Skipped</div>
            <div className="text-[40px] font-light leading-none text-[#737373] tabular-nums mt-1">
              {testsSkipped !== undefined ? testsSkipped : '—'}
            </div>
          </div>
        </div>
      )}

      {/* Security requirements list */}
      {reqEntries.length > 0 && (
        <div className="space-y-2">
          <div className="text-xs font-mono text-[#737373] uppercase tracking-wider mb-2">
            Deterministic Security Gates
          </div>
          <div className="border border-[#1F1F1F] divide-y divide-[#1F1F1F]">
            {reqEntries.map(([key, reqVal]: [string, any]) => {
              const passed =
                typeof reqVal === 'boolean'
                  ? reqVal
                  : reqVal && typeof reqVal === 'object'
                  ? reqVal.passed ?? reqVal.status === 'PASS'
                  : undefined;
              const notRun = reqVal === 'NOT_RUN' || reqVal === undefined || reqVal === null;

              return (
                <div key={key} className="flex items-center justify-between px-3 py-2 text-xs">
                  <span className="text-[#A3A3A3] font-mono capitalize">
                    {formatRequirementName(key)}
                  </span>
                  <div className="flex items-center gap-2">
                    {notRun ? (
                      <span className="text-[#737373] font-mono uppercase">Not run</span>
                    ) : passed ? (
                      <div className="flex items-center gap-1.5 text-[#22C55E] font-mono">
                        <span className="w-1.5 h-1.5 rounded-none bg-[#22C55E]" />
                        <span>Passed</span>
                      </div>
                    ) : (
                      <div className="flex items-center gap-1.5 text-[#EF4444] font-mono">
                        <span className="w-1.5 h-1.5 rounded-none bg-[#EF4444]" />
                        <span>Failed</span>
                      </div>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Overall validation line */}
      {payload.validated !== undefined && (
        <div className="flex flex-col sm:flex-row sm:items-baseline justify-between gap-1 py-2 border-b border-[#1F1F1F]">
          <span className="text-xs font-mono text-[#737373] uppercase tracking-wider">
            Overall Status
          </span>
          <div className="flex items-baseline gap-2">
            <span
              className={`text-base font-medium ${
                isValidated ? 'text-[#22C55E]' : 'text-[#EF4444]'
              }`}
            >
              {isValidated ? 'Validated' : 'Not validated'}
            </span>
            {!isValidated && validationReason && (
              <span className="text-xs text-[#A3A3A3] font-mono">
                ({validationReason})
              </span>
            )}
          </div>
        </div>
      )}

      {/* Judge Decision (Separate row, never conflated with validation) */}
      {judgeDecision && (
        <div className="p-3 border border-[#1F1F1F] bg-[#050505] space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-xs font-mono text-[#737373] uppercase">
              LLM Judge Evaluation
            </span>
            <span
              className={`text-xs font-mono uppercase ${
                typeof judgeDecision === 'object' &&
                (judgeDecision.decision === 'APPROVED' || judgeDecision.status === 'APPROVED')
                  ? 'text-[#22C55E]'
                  : 'text-[#EF4444]'
              }`}
            >
              {typeof judgeDecision === 'object'
                ? judgeDecision.decision || judgeDecision.status || 'EVALUATED'
                : String(judgeDecision)}
            </span>
          </div>
          {typeof judgeDecision === 'object' && judgeDecision.rationale && (
            <div className="text-xs text-[#A3A3A3] pt-1">
              {judgeDecision.rationale}
            </div>
          )}
        </div>
      )}

      {/* Test output tail excerpt */}
      {testOutput && (
        <div className="space-y-1 pt-2">
          <div className="flex items-center justify-between text-[11px] font-mono text-[#737373]">
            <span>SANITIZED EXCERPT</span>
            {testOutputLines.length > 200 && (
              <button
                type="button"
                onClick={() => setShowFullOutput(!showFullOutput)}
                className="text-[#E5E5E5] hover:underline"
              >
                {showFullOutput
                  ? 'Show last 200 lines'
                  : `Show all ${testOutputLines.length} lines`}
              </button>
            )}
          </div>
          <div className="bg-[#050505] border border-[#1F1F1F] p-3 max-h-[320px] overflow-y-auto">
            <pre className="font-mono text-xs text-[#A3A3A3] whitespace-pre-wrap leading-relaxed select-text">
              {displayLines.join('\n')}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
