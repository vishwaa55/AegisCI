import React, { useState } from 'react';
import { parseUnifiedDiff, middleTruncate } from '../../utils/diffParser';

interface PatchViewerProps {
  patchDiff: string | null | undefined;
  isBackendTruncated?: boolean;
}

export const PatchViewer: React.FC<PatchViewerProps> = ({
  patchDiff,
  isBackendTruncated = false,
}) => {
  const [isExpanded, setIsExpanded] = useState<boolean>(false);

  if (!patchDiff || !patchDiff.trim()) {
    return (
      <div className="p-4 bg-canvas border border-line text-[13px] font-mono text-text-3">
        No patch was recorded for this step.
      </div>
    );
  }

  const files = parseUnifiedDiff(patchDiff);

  if (files.length === 0) {
    return (
      <div className="p-4 bg-canvas border border-line text-[13px] font-mono text-text-3">
        No patch was recorded for this step.
      </div>
    );
  }

  // Check if any file was flagged as unparseable
  if (files.length === 1 && files[0].isUnparseable) {
    return (
      <div className="space-y-2">
        <span className="telemetry text-signal-red text-[11px]">Could not parse as a diff.</span>
        <pre className="p-4 bg-canvas border border-line text-[13px] font-mono text-text-2 overflow-x-auto whitespace-pre">
          {patchDiff}
        </pre>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      {files.map((file, fileIdx) => {
        const totalLines = file.lines.length;
        const needsCollapse = totalLines > 60;
        const visibleLines = needsCollapse && !isExpanded ? file.lines.slice(0, 60) : file.lines.slice(0, 2000);

        return (
          <div key={fileIdx} className="border border-line bg-canvas">
            {/* File Header */}
            <div className="h-10 px-4 bg-surface border-b border-line flex items-center justify-between">
              <div className="flex items-center space-x-3">
                <span
                  title={file.path}
                  className="font-mono text-[13px] text-text font-medium select-none"
                >
                  {middleTruncate(file.path, 48)}
                </span>
                <span className="font-mono text-[12px] text-signal-green">
                  +{file.additions}
                </span>
                <span className="font-mono text-[12px] text-signal-red">
                  −{file.deletions}
                </span>
              </div>

              {needsCollapse && !isExpanded && (
                <button
                  type="button"
                  onClick={() => setIsExpanded(true)}
                  className="telemetry text-text-2 hover:text-text transition-colors duration-150 cursor-pointer bg-transparent border-none p-0 focus:outline-none focus:ring-1 focus:ring-signal-blue"
                >
                  Show all {totalLines} lines
                </button>
              )}
            </div>

            {/* Diff Body */}
            <div className="overflow-x-auto font-mono text-[13px] leading-[1.6]">
              <table className="w-full border-collapse">
                <tbody>
                  {visibleLines.map((line, lineIdx) => {
                    const isAdd = line.type === 'add';
                    const isDel = line.type === 'del';
                    const isHunk = line.type === 'hunk-header';

                    if (isHunk) {
                      return (
                        <tr key={lineIdx} className="bg-surface text-text-3">
                          <td colSpan={3} className="px-4 py-1 select-none">
                            {line.text}
                          </td>
                        </tr>
                      );
                    }

                    return (
                      <tr key={lineIdx} className="hover:bg-surface/50">
                        {/* Old Line Gutter */}
                        <td className="w-12 px-2 text-right text-text-3 tabular-nums select-none border-r border-line">
                          {line.oldLineNumber ?? ''}
                        </td>
                        {/* New Line Gutter */}
                        <td className="w-12 px-2 text-right text-text-3 tabular-nums select-none border-r border-line">
                          {line.newLineNumber ?? ''}
                        </td>
                        {/* Content */}
                        <td
                          className={`px-3 whitespace-pre relative ${
                            isAdd
                              ? 'border-l-2 border-signal-green text-text'
                              : isDel
                              ? 'border-l-2 border-signal-red text-text'
                              : 'text-text-2'
                          }`}
                        >
                          <span className="select-none inline-block w-4 text-text-3">
                            {isAdd ? '+' : isDel ? '−' : ' '}
                          </span>
                          {line.text}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Truncation warning if applicable */}
            {(isBackendTruncated || totalLines > 2000) && (
              <div className="p-3 bg-surface border-t border-line telemetry text-text-3 text-[11px]">
                Showing {Math.min(2000, totalLines)} of {totalLines} lines. The backend truncated this patch.
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};
