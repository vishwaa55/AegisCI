import { describe, it, expect } from 'vitest';
import {
  formatEscalationStatus,
  formatAttemptStatus,
  validateReferenceUrl,
} from '../statusMapping';
import { parseEscalationQuery } from '../../components/escalations/EscalationsListView';
import type { EscalationItem } from '../../types';

describe('Escalations - Query Parsing, Status Mapping, and Security Validation', () => {
  it('parses valid query params and falls back to defaults for invalid values', () => {
    const valid = parseEscalationQuery('?status=awaiting&pipeline=security&sort=oldest');
    expect(valid).toEqual({
      status: 'awaiting',
      pipeline: 'security',
      sort: 'oldest',
      needsReplace: false,
    });

    const invalid = parseEscalationQuery('?status=bogus&pipeline=unknown&sort=random');
    expect(invalid).toEqual({
      status: 'all',
      pipeline: 'all',
      sort: 'newest',
      needsReplace: true,
    });
  });

  it('maps escalation and attempt statuses and renders unknown values in text-3', () => {
    expect(formatEscalationStatus('awaiting').label).toBe('AWAITING HUMAN REVIEW');
    expect(formatEscalationStatus('resolved').label).toBe('MANUALLY RESOLVED');
    expect(formatEscalationStatus('resolved').markerColor).toBe('green');
    expect(formatEscalationStatus('custom_unknown').textClass).toBe('text-text-3');

    expect(formatAttemptStatus('VALIDATED')?.markerColor).toBe('green');
    expect(formatAttemptStatus('FAILED')?.markerColor).toBe('red');
    expect(formatAttemptStatus('REJECTED')?.markerColor).toBe('red');
    expect(formatAttemptStatus('RETRY')?.markerColor).toBe('blue');
    expect(formatAttemptStatus('INCOMPLETE')?.markerColor).toBe('neutral');
    expect(formatAttemptStatus(null)).toBeNull();
  });

  it('validates reference URLs strictly against https, host, repository, and path rules', () => {
    const repo = 'octocat/Hello-World';
    expect(validateReferenceUrl('', repo)).toBeNull();
    expect(validateReferenceUrl('https://github.com/octocat/Hello-World/pull/42', repo)).toBeNull();
    expect(validateReferenceUrl('https://github.com/OCTOCAT/hello-world/issues/10', repo)).toBeNull();
    expect(validateReferenceUrl('https://github.com/octocat/Hello-World/commit/abc1234', repo)).toBeNull();

    expect(validateReferenceUrl('javascript:alert(1)', repo)).not.toBeNull();
    expect(validateReferenceUrl('http://github.com/octocat/Hello-World/pull/42', repo)).not.toBeNull();
    expect(validateReferenceUrl('https://user:pass@github.com/octocat/Hello-World/pull/42', repo)).not.toBeNull();
    expect(validateReferenceUrl('https://evil.com/octocat/Hello-World/pull/42', repo)).not.toBeNull();
    expect(validateReferenceUrl('https://github.com/other/repo/pull/42', repo)).not.toBeNull();
    expect(validateReferenceUrl('https://github.com/octocat/Hello-World/blob/main/README.md', repo)).not.toBeNull();
  });

  it('deduplicates paginated escalation items by incident_id without dropping order', () => {
    const makeItem = (id: string): EscalationItem => ({
      incident_id: id,
      run_id: id,
      repository: 'octocat/Hello-World',
      branch: 'main',
      pipeline: 'functional',
      category: null,
      severity: null,
      escalated_at: '2026-11-20T10:00:00Z',
      escalated_at_source: 'event',
      escalation_reason: 'Max attempts reached',
      attempts_used: 3,
      max_attempts: 3,
      resolution_status: 'awaiting',
      original_status: 'escalated',
      outcome: { label: 'Escalated', summary: 'Stopped' },
    });

    const map = new Map<string, EscalationItem>();
    const order: string[] = [];
    for (const item of [makeItem('esc-1'), makeItem('esc-2'), makeItem('esc-1')]) {
      if (!map.has(item.incident_id)) {
        order.push(item.incident_id);
      }
      map.set(item.incident_id, item);
    }

    expect(order).toEqual(['esc-1', 'esc-2']);
    expect(map.size).toBe(2);
  });
});

