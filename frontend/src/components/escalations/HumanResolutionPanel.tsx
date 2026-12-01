import React, { useState, useRef, useEffect } from 'react';
import { api } from '../../api/client';
import type { HumanResolutionData } from '../../types';
import { validateReferenceUrl } from '../../utils/statusMapping';
import { middleTruncate } from '../../utils/diffParser';

interface HumanResolutionPanelProps {
  incidentId: string;
  repository: string;
  originalStatus: string;
  resolution: HumanResolutionData | null;
  onResolutionRecorded: (resolution: HumanResolutionData) => void;
  onConflictReload: () => void;
  noteInputRef?: React.RefObject<HTMLTextAreaElement>;
}

function generateUuid(): string {
  if (typeof crypto !== 'undefined' && crypto.randomUUID) {
    return crypto.randomUUID();
  }
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    const v = c === 'x' ? r : (r & 0x3) | 0x8;
    return v.toString(16);
  });
}

export const HumanResolutionPanel: React.FC<HumanResolutionPanelProps> = ({
  incidentId,
  repository,
  originalStatus,
  resolution,
  onResolutionRecorded,
  onConflictReload,
  noteInputRef,
}) => {
  const [note, setNote] = useState<string>('');
  const [referenceUrl, setReferenceUrl] = useState<string>('');
  const [refError, setRefError] = useState<string | null>(null);

  const [isConfirming, setIsConfirming] = useState<boolean>(false);
  const [isSubmitting, setIsSubmitting] = useState<boolean>(false);
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [conflictNotice, setConflictNotice] = useState<boolean>(false);
  const [noteExpanded, setNoteExpanded] = useState<boolean>(false);
  const [justRecorded, setJustRecorded] = useState<boolean>(false);

  const idempotencyKeyRef = useRef<string | null>(null);
  const confirmButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (isConfirming) {
      confirmButtonRef.current?.focus();
    }
  }, [isConfirming]);

  const trimmedNote = note.trim();
  const isNoteValid = trimmedNote.length > 0 && trimmedNote.length <= 2000;

  const handleReferenceBlur = () => {
    if (!referenceUrl.trim()) {
      setRefError(null);
      return;
    }
    setRefError(validateReferenceUrl(referenceUrl, repository));
  };

  const handleOpenConfirm = () => {
    const urlErr = referenceUrl.trim() ? validateReferenceUrl(referenceUrl, repository) : null;
    if (urlErr) {
      setRefError(urlErr);
      return;
    }
    setRefError(null);
    setSubmitError(null);
    idempotencyKeyRef.current = generateUuid();
    setIsConfirming(true);
  };

  const handleConfirmSubmit = async () => {
    if (isSubmitting || !isNoteValid) return;
    if (!idempotencyKeyRef.current) {
      idempotencyKeyRef.current = generateUuid();
    }

    setIsSubmitting(true);
    setSubmitError(null);
    setConflictNotice(false);

    try {
      const created = await api.postEscalationResolution(
        incidentId,
        {
          note: trimmedNote,
          reference_url: referenceUrl.trim() ? referenceUrl.trim() : null,
        },
        idempotencyKeyRef.current
      );
      setJustRecorded(true);
      setIsConfirming(false);
      onResolutionRecorded(created);
    } catch (err: any) {
      if (err.status === 409) {
        setConflictNotice(true);
        setIsConfirming(false);
        onConflictReload();
      } else {
        setSubmitError(err.message || 'Could not record the resolution.');
      }
    } finally {
      setIsSubmitting(false);
    }
  };

  // Recorded state
  if (resolution) {
    const validRefLink =
      resolution.reference_url &&
        validateReferenceUrl(resolution.reference_url, repository) === null
        ? resolution.reference_url
        : null;

    const formatTimestamp = (iso: string | null) => {
      if (!iso) return { display: '—', full: '' };
      try {
        const d = new Date(iso);
        return {
          display: d.toLocaleString([], {
            year: 'numeric',
            month: 'short',
            day: '2-digit',
            hour12: false,
            hour: '2-digit',
            minute: '2-digit',
            second: '2-digit',
          }),
          full: d.toISOString(),
        };
      } catch {
        return { display: iso, full: iso };
      }
    };

    const ts = formatTimestamp(resolution.created_at);
    const isLongNote = resolution.note.length > 260;

    return (
      <section aria-label="Human resolution" className="space-y-4">
        {conflictNotice && (
          <div className="border border-line-strong bg-surface px-4 py-3 text-sm text-text-2">
            This incident was already resolved. The recorded resolution is shown below.
          </div>
        )}

        <div className="relative p-8 bg-surface border border-line">
          {/* 4 Corner Brackets (12px x 12px, 2px, #525252) */}
          <span
            aria-hidden="true"
            className={`absolute top-0 left-0 w-3 h-3 border-t-2 border-l-2 border-bracket pointer-events-none ${justRecorded ? 'motion-safe:animate-[fadeIn_300ms_ease-out_forwards]' : ''
              }`}
          />
          <span
            aria-hidden="true"
            className={`absolute top-0 right-0 w-3 h-3 border-t-2 border-r-2 border-bracket pointer-events-none ${justRecorded ? 'motion-safe:animate-[fadeIn_300ms_ease-out_forwards]' : ''
              }`}
          />
          <span
            aria-hidden="true"
            className={`absolute bottom-0 left-0 w-3 h-3 border-b-2 border-l-2 border-bracket pointer-events-none ${justRecorded ? 'motion-safe:animate-[fadeIn_300ms_ease-out_forwards]' : ''
              }`}
          />
          <span
            aria-hidden="true"
            className={`absolute bottom-0 right-0 w-3 h-3 border-b-2 border-r-2 border-bracket pointer-events-none ${justRecorded ? 'motion-safe:animate-[fadeIn_300ms_ease-out_forwards]' : ''
              }`}
          />

          <div className="space-y-6">
            <div className="space-y-2">
              <div className="telemetry text-text-3">RESOLUTION RECORDED</div>
              <div className="flex items-center gap-3">
                <span className="w-[6px] h-[6px] bg-signal-green shrink-0" aria-hidden="true" />
                <h2 className="text-[clamp(2rem,4vw,3rem)] font-bold tracking-[-0.04em] leading-[1.0] text-text">
                  Manually resolved
                </h2>
              </div>
            </div>

            <dl className="divide-y divide-line border-t border-line">
              <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                <dt className="telemetry text-text-3">Recorded</dt>
                <dd className="md:col-span-2 font-mono text-[13px] text-text" title={ts.full}>
                  {ts.display}
                </dd>
              </div>

              <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                <dt className="telemetry text-text-3">Note</dt>
                <dd className="md:col-span-2 text-[16px] text-text-2 whitespace-pre-wrap leading-[1.55]">
                  <div className={isLongNote && !noteExpanded ? 'line-clamp-6' : ''}>
                    {resolution.note}
                  </div>
                  {isLongNote && (
                    <button
                      type="button"
                      onClick={() => setNoteExpanded(!noteExpanded)}
                      className="mt-1 font-mono text-[12px] text-text hover:underline bg-transparent border-none p-0 cursor-pointer"
                    >
                      {noteExpanded ? 'Show less' : 'Show full text'}
                    </button>
                  )}
                </dd>
              </div>

              {validRefLink && (
                <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                  <dt className="telemetry text-text-3">Reference</dt>
                  <dd className="md:col-span-2">
                    <a
                      href={validRefLink}
                      target="_blank"
                      rel="noopener noreferrer"
                      title={validRefLink}
                      className="font-mono text-[13px] text-text hover:underline break-all"
                    >
                      {middleTruncate(validRefLink, 64)} ↗
                    </a>
                  </dd>
                </div>
              )}

              <div className="py-3 grid grid-cols-1 md:grid-cols-3 gap-2">
                <dt className="telemetry text-text-3">Execution record</dt>
                <dd className="md:col-span-2 text-[16px] text-text-2">
                  Unchanged. AegisCI status: {originalStatus}.
                </dd>
              </div>
            </dl>

            <p className="text-[13px] text-text-3 pt-2 border-t border-line">
              Resolved records are final in this build. Reopening is not available.
            </p>
          </div>
        </div>
      </section>
    );
  }

  // Awaiting human review form
  return (
    <section
      id="human-resolution-panel"
      aria-label="Human resolution"
      className="bg-surface border border-line p-6 md:p-8 space-y-6"
    >
      <div className="space-y-2">
        <div className="telemetry text-text-3">HUMAN RESOLUTION</div>
        <p className="text-[16px] text-text-2 leading-[1.55]">
          Record what you reviewed and what you did outside AegisCI. Recording does not merge, revert or change the repository or the agent workflow.
        </p>
      </div>

      <div className="space-y-4">
        {/* Note field */}
        <div className="space-y-2">
          <label htmlFor="resolution-note" className="block telemetry text-text-3">
            Resolution note
          </label>
          <textarea
            id="resolution-note"
            ref={noteInputRef}
            value={note}
            onChange={(e) => setNote(e.target.value)}
            readOnly={isSubmitting}
            maxLength={2000}
            rows={4}
            placeholder="Describe the root cause verified and the manual fix applied..."
            className="w-full min-h-[120px] bg-canvas border border-line p-3 text-[16px] text-text placeholder:text-text-3 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          />
          <div className="flex justify-end">
            <span className="font-mono text-[11px] text-text-3">
              {note.length} / 2,000
            </span>
          </div>
        </div>

        {/* Reference URL */}
        <div className="space-y-1.5">
          <label htmlFor="resolution-ref" className="block telemetry text-text-3">
            Reference (optional)
          </label>
          <input
            id="resolution-ref"
            type="url"
            value={referenceUrl}
            onChange={(e) => setReferenceUrl(e.target.value)}
            onBlur={handleReferenceBlur}
            readOnly={isSubmitting}
            placeholder={`https://github.com/${repository}/pull/123`}
            className="w-full bg-canvas border border-line px-3 py-2 font-mono text-[13px] text-text placeholder:text-text-3 rounded-none focus:outline-none focus:ring-2 focus:ring-signal-blue"
          />
          <p className="text-[12px] text-text-3">
            A pull request, commit or issue link in {repository}.
          </p>
          {refError && (
            <p className="text-[13px] text-signal-red" role="alert">
              {refError}
            </p>
          )}
        </div>

        {/* Error banner */}
        {submitError && (
          <div className="border-l-2 border-signal-red bg-canvas px-4 py-3 space-y-1" role="alert">
            <p className="text-sm text-signal-red">
              Could not record the resolution. Your note is kept. Try again.
            </p>
            <p className="font-mono text-xs text-text-2">{submitError}</p>
          </div>
        )}

        {/* Primary button or Confirmation row */}
        {!isConfirming ? (
          <div className="pt-2">
            <button
              type="button"
              disabled={!isNoteValid || isSubmitting}
              onClick={handleOpenConfirm}
              className="bg-action text-canvas font-sans text-[14px] font-medium px-5 py-2.5 rounded-none disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-surface"
            >
              Record resolution
            </button>
          </div>
        ) : (
          <div className="border-t border-line-strong pt-4 space-y-3 motion-safe:animate-[fadeIn_200ms_cubic-bezier(0.16,1,0.3,1)_forwards]">
            <p className="text-[15px] text-text">
              Record this incident as manually resolved? This saves your note. It does not change the repository.
            </p>
            <div className="flex items-center gap-4">
              <button
                ref={confirmButtonRef}
                type="button"
                disabled={isSubmitting}
                onClick={handleConfirmSubmit}
                className="bg-action text-canvas font-sans text-[14px] font-medium px-5 py-2 rounded-none disabled:opacity-40 cursor-pointer focus:outline-none focus:ring-2 focus:ring-signal-blue focus:ring-offset-2 focus:ring-offset-surface"
              >
                {isSubmitting ? 'Recording…' : 'Confirm recording'}
              </button>
              <button
                type="button"
                disabled={isSubmitting}
                onClick={() => setIsConfirming(false)}
                className="text-sm font-mono text-text-2 hover:text-text bg-transparent border-none px-2 py-2 cursor-pointer disabled:opacity-40 focus:outline-none focus:ring-2 focus:ring-signal-blue"
              >
                Cancel
              </button>
            </div>
          </div>
        )}
      </div>
    </section>
  );
};

