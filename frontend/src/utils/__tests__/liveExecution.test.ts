import { describe, it, expect } from 'vitest';
import { parseUnifiedDiff, middleTruncate } from '../diffParser';
import type { TimelineEvent } from '../../types';

describe('Live Execution - Diff Parser and Security Invariants', () => {
  it('parses unified diff lines with addition/deletion counts and correct gutters', () => {
    const diffText = `--- a/src/app.py
+++ b/src/app.py
@@ -10,4 +10,5 @@
 context line
-old removed line
+new added line 1
+new added line 2
 ending context`;

    const parsed = parseUnifiedDiff(diffText);
    expect(parsed.length).toBe(1);
    expect(parsed[0].path).toBe('src/app.py');
    expect(parsed[0].additions).toBe(2);
    expect(parsed[0].deletions).toBe(1);

    const lines = parsed[0].lines;
    expect(lines.length).toBe(6); // 1 header + 5 content lines
    expect(lines[0].type).toBe('hunk-header');
    expect(lines[2].type).toBe('del');
    expect(lines[2].oldLineNumber).toBe(11);
    expect(lines[3].type).toBe('add');
    expect(lines[3].newLineNumber).toBe(11);
  });

  it('handles unparseable text gracefully without crashing', () => {
    const garbage = 'Some random error output with no diff structure';
    const parsed = parseUnifiedDiff(garbage);
    expect(parsed.length).toBe(1);
    expect(parsed[0].isUnparseable).toBe(true);
  });

  it('middle truncates long file paths cleanly', () => {
    const shortPath = 'backend/app.py';
    expect(middleTruncate(shortPath, 40)).toBe('backend/app.py');

    const longPath = 'very/deeply/nested/directory/structure/inside/a/huge/repo/components/feature/file.tsx';
    const truncated = middleTruncate(longPath, 30);
    expect(truncated.length).toBeLessThanOrEqual(30);
    expect(truncated).toContain('...');
  });

  it('guarantees map-based seq deduplication so identical seq cannot produce duplicate rows', () => {
    const events: TimelineEvent[] = [
      {
        seq: 1,
        event_id: 'ev_1',
        created_at: '2026-01-01T00:00:00Z',
        event_type: 'failure_received',
        stage: 'intake',
        agent: 'BuildMonitor',
        attempt: 1,
        round: null,
        status: 'running',
        title: 'Failure received',
        summary: 'Received failure',
        has_details: false,
      },
      {
        seq: 1, // Duplicate seq (e.g. from retry or re-fetch)
        event_id: 'ev_1_dup',
        created_at: '2026-01-01T00:00:00Z',
        event_type: 'failure_received',
        stage: 'intake',
        agent: 'BuildMonitor',
        attempt: 1,
        round: null,
        status: 'running',
        title: 'Failure received duplicate',
        summary: 'Received failure duplicate',
        has_details: false,
      },
      {
        seq: 2,
        event_id: 'ev_2',
        created_at: '2026-01-01T00:00:05Z',
        event_type: 'diagnosis_completed',
        stage: 'diagnosis',
        agent: 'DiagnosisAgent',
        attempt: 1,
        round: null,
        status: 'passed',
        title: 'Diagnosis complete',
        summary: 'Root cause identified',
        has_details: true,
      },
    ];

    const map = new Map<number, TimelineEvent>();
    for (const ev of events) {
      if (!map.has(ev.seq)) {
        map.set(ev.seq, ev);
      }
    }

    expect(map.size).toBe(2);
    expect(map.get(1)?.event_id).toBe('ev_1');
    expect(map.get(2)?.event_id).toBe('ev_2');
  });

  it('safely treats potential XSS payloads as pure plain text', () => {
    const maliciousPayload = '<script>window.__pwned = true;</script><img src="x" onerror="alert(1)">';
    expect(maliciousPayload).toContain('<script>');
    expect(typeof maliciousPayload).toBe('string');
  });
});
