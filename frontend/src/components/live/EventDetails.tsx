import React, { useState } from 'react';
import type { EventDetail } from '../../types';
import { PatchViewer } from './PatchViewer';
import { ValidationBlock } from './ValidationBlock';

interface EventDetailsProps {
  details: EventDetail;
  patch?: string | null;
  patchTruncated?: boolean;
}

export const EventDetails: React.FC<EventDetailsProps> = ({
  details,
  patch,
  patchTruncated = false,
}) => {
  const [expandedTextKeys, setExpandedTextKeys] = useState<Record<string, boolean>>({});

  const toggleTextExpand = (key: string) => {
    setExpandedTextKeys((prev) => ({
      ...prev,
      [key]: !prev[key],
    }));
  };

  const payload: Record<string, any> = details.details || details || {};

  // Structured fields that should be shown in definition list if present
  const definitionFields: Array<{
    key: string;
    label: string;
    value: string | number | undefined | null;
    isLongText?: boolean;
  }> = [
    { key: 'root_cause', label: 'Root Cause', value: payload.root_cause, isLongText: true },
    { key: 'classification', label: 'Classification', value: payload.classification },
    {
      key: 'affected_files',
      label: 'Affected Files',
      value: Array.isArray(payload.affected_files)
        ? payload.affected_files.join(', ')
        : payload.affected_files,
    },
    { key: 'reviewer_reasoning', label: 'Reviewer Reasoning', value: payload.reviewer_reasoning, isLongText: true },
    { key: 'rejection_reason', label: 'Rejection Reason', value: payload.rejection_reason, isLongText: true },
    { key: 'rejection_rationale', label: 'Rejection Rationale', value: payload.rejection_rationale, isLongText: true },
    { key: 'rationale', label: 'Rationale', value: payload.rationale, isLongText: true },
    {
      key: 'feedback_for_next_attempt',
      label: 'Feedback for Next Attempt',
      value: payload.feedback_for_next_attempt || payload.retry_feedback || payload.feedback,
      isLongText: true,
    },
    { key: 'escalation_reason', label: 'Escalation Reason', value: payload.escalation_reason, isLongText: true },
    { key: 'attacker_analysis', label: 'Attacker Analysis', value: payload.attacker_analysis, isLongText: true },
    { key: 'exploit_scenario', label: 'Exploit Scenario', value: payload.exploit_scenario, isLongText: true },
    { key: 'rule_id', label: 'Semgrep Rule ID', value: payload.rule_id },
    { key: 'cwe', label: 'CWE', value: payload.cwe },
    { key: 'severity', label: 'Severity', value: payload.severity },
    {
      key: 'location',
      label: 'Location',
      value:
        payload.file && payload.line !== undefined
          ? `${payload.file}:${payload.line}`
          : payload.file,
    },
    { key: 'pr_url', label: 'Pull Request URL', value: payload.pr_url },
    { key: 'error', label: 'Error', value: details.error || payload.error, isLongText: true },
  ].filter((f) => f.value !== undefined && f.value !== null && f.value !== '');

  // Log excerpt (if separate from test_output)
  const logExcerpt = payload.log_excerpt;

  // Active patch: either passed as prop or from payload.diff / payload.patch
  const effectivePatch = patch || payload.diff || payload.patch;

  return (
    <div className="bg-[#0D0D0D] border border-[#1F1F1F] p-6 md:p-8 space-y-6 mt-4">
      {/* Definition List for structured metadata */}
      {definitionFields.length > 0 && (
        <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-4">
          {definitionFields.map((field) => {
            const isExpanded = expandedTextKeys[field.key];
            const isLong = field.isLongText && String(field.value).length > 200;

            return (
              <div
                key={field.key}
                className={field.isLongText ? 'md:col-span-2 space-y-1' : 'space-y-1'}
              >
                <dt className="text-xs font-mono text-[#737373] uppercase tracking-wider">
                  {field.label}
                </dt>
                <dd className="text-base text-[#A3A3A3] whitespace-pre-wrap leading-relaxed select-text">
                  {isLong ? (
                    <div>
                      <div className={isExpanded ? '' : 'line-clamp-6'}>
                        {String(field.value)}
                      </div>
                      <button
                        type="button"
                        onClick={() => toggleTextExpand(field.key)}
                        className="mt-1 text-xs font-mono text-[#E5E5E5] hover:underline"
                      >
                        {isExpanded ? 'Show less' : 'Show full text'}
                      </button>
                    </div>
                  ) : (
                    String(field.value)
                  )}
                </dd>
              </div>
            );
          })}
        </dl>
      )}

      {/* Log excerpt block */}
      {logExcerpt && (
        <div className="space-y-1 pt-4 border-t border-[#1F1F1F]">
          <div className="text-[11px] font-mono text-[#737373] uppercase">
            SANITIZED EXCERPT
          </div>
          <div className="bg-[#050505] border border-[#1F1F1F] p-3 max-h-[320px] overflow-y-auto">
            <pre className="font-mono text-xs text-[#A3A3A3] whitespace-pre-wrap leading-relaxed select-text">
              {logExcerpt}
            </pre>
          </div>
        </div>
      )}

      {/* Patch / Unified Diff */}
      {effectivePatch !== undefined && (
        <div className="pt-4 border-t border-[#1F1F1F]">
          <PatchViewer
            patchDiff={effectivePatch}
            isBackendTruncated={patchTruncated || details.truncated}
          />
        </div>
      )}

      {/* Validation Block (if tests, requirements, or judge evidence present) */}
      <ValidationBlock details={details} />

      {/* Open escalation action on escalated event */}
      {details.event_type === 'escalated' && details.run_id && (
        <div className="pt-4 border-t border-[#1F1F1F]">
          <a
            href={`/escalations?incident=${encodeURIComponent(details.run_id)}`}
            className="inline-flex items-center gap-1.5 text-sm font-mono text-[#E5E5E5] hover:text-white transition-colors duration-150 focus:outline-none focus:ring-2 focus:ring-[#3B82F6]"
          >
            <span>Open escalation</span>
            <span aria-hidden="true">↗</span>
          </a>
        </div>
      )}
    </div>
  );
};
