export interface ParsedDiffLine {
  type: 'add' | 'del' | 'context' | 'hunk-header' | 'header';
  text: string;
  oldLineNumber: number | null;
  newLineNumber: number | null;
}

export interface ParsedFileDiff {
  path: string;
  additions: number;
  deletions: number;
  lines: ParsedDiffLine[];
  isUnparseable: boolean;
  rawText: string;
}

export function middleTruncate(str: string, maxLength: number = 40): string {
  if (!str || str.length <= maxLength) return str;
  const charsToShow = maxLength - 3;
  const frontChars = Math.ceil(charsToShow / 2);
  const backChars = Math.floor(charsToShow / 2);
  return str.substring(0, frontChars) + '...' + str.substring(str.length - backChars);
}

export function parseUnifiedDiff(diffText: string | null | undefined): ParsedFileDiff[] {
  if (!diffText || !diffText.trim()) {
    return [];
  }

  const rawLines = diffText.split(/\r?\n/);
  const files: ParsedFileDiff[] = [];

  let currentFile: ParsedFileDiff | null = null;
  let oldLineCounter = 0;
  let newLineCounter = 0;
  let hasParsedHunk = false;

  for (let i = 0; i < rawLines.length; i++) {
    const line = rawLines[i];

    // File header: --- a/path or --- path
    if (line.startsWith('--- ')) {
      // If previous file had lines, push it
      if (currentFile && currentFile.lines.length > 0) {
        files.push(currentFile);
      }
      currentFile = {
        path: '',
        additions: 0,
        deletions: 0,
        lines: [],
        isUnparseable: false,
        rawText: '',
      };
      continue;
    }

    if (line.startsWith('+++ ')) {
      if (!currentFile) {
        currentFile = {
          path: '',
          additions: 0,
          deletions: 0,
          lines: [],
          isUnparseable: false,
          rawText: '',
        };
      }
      let targetPath = line.substring(4).trim();
      if (targetPath.startsWith('b/') || targetPath.startsWith('a/')) {
        targetPath = targetPath.substring(2);
      }
      if (targetPath === '/dev/null') {
        targetPath = '(deleted)';
      }
      currentFile.path = targetPath;
      continue;
    }

    // Hunk header: @@ -old,count +new,count @@
    if (line.startsWith('@@')) {
      hasParsedHunk = true;
      if (!currentFile) {
        currentFile = {
          path: 'unknown-file',
          additions: 0,
          deletions: 0,
          lines: [],
          isUnparseable: false,
          rawText: '',
        };
      }

      const match = line.match(/@@\s*-(\d+)(?:,\d+)?\s*\+(\d+)(?:,\d+)?\s*@@/);
      if (match) {
        oldLineCounter = parseInt(match[1], 10);
        newLineCounter = parseInt(match[2], 10);
      }

      currentFile.lines.push({
        type: 'hunk-header',
        text: line,
        oldLineNumber: null,
        newLineNumber: null,
      });
      continue;
    }

    // Line content inside hunk
    if (currentFile) {
      if (line.startsWith('+')) {
        currentFile.additions++;
        currentFile.lines.push({
          type: 'add',
          text: line.substring(1),
          oldLineNumber: null,
          newLineNumber: newLineCounter++,
        });
      } else if (line.startsWith('-')) {
        currentFile.deletions++;
        currentFile.lines.push({
          type: 'del',
          text: line.substring(1),
          oldLineNumber: oldLineCounter++,
          newLineNumber: null,
        });
      } else if (line.startsWith(' ') || line === '') {
        currentFile.lines.push({
          type: 'context',
          text: line.startsWith(' ') ? line.substring(1) : line,
          oldLineNumber: oldLineCounter++,
          newLineNumber: newLineCounter++,
        });
      } else if (line.startsWith('\\ No newline at end of file')) {
        currentFile.lines.push({
          type: 'context',
          text: line,
          oldLineNumber: null,
          newLineNumber: null,
        });
      } else {
        // Line without standard diff prefix
        currentFile.lines.push({
          type: 'header',
          text: line,
          oldLineNumber: null,
          newLineNumber: null,
        });
      }
    }
  }

  if (currentFile && currentFile.lines.length > 0) {
    files.push(currentFile);
  }

  // If no hunks could be parsed and raw text was provided, return unparseable file diff
  if (files.length === 0 || (!hasParsedHunk && rawLines.length > 0)) {
    return [
      {
        path: 'Raw output',
        additions: 0,
        deletions: 0,
        lines: rawLines.map((l) => ({
          type: 'context',
          text: l,
          oldLineNumber: null,
          newLineNumber: null,
        })),
        isUnparseable: true,
        rawText: diffText,
      },
    ];
  }

  return files;
}
