import { describe, it, expect } from 'vitest';
import { formatReportOutcome } from '../statusMapping';
import { parseReportQuery } from '../../components/report/ReportView';

describe('Report - Query Parsing and Outcome Classification Mapping', () => {
  it('parses valid report query parameters and falls back to defaults for invalid values', () => {
    const valid = parseReportQuery(
      '?evaluation=phase4_v2_1794252378&eligibility=eligible&type=security&outcome=escalated&escalation=escalated&sort=attempts&dir=desc&evidence=id1,id2'
    );
    expect(valid).toEqual({
      evaluation: 'phase4_v2_1794252378',
      eligibility: 'eligible',
      type: 'security',
      outcome: 'escalated',
      escalation: 'escalated',
      sort: 'attempts',
      dir: 'desc',
      evidenceIds: ['id1', 'id2'],
    });

    const invalid = parseReportQuery('?eligibility=bogus&type=other&escalation=bad&sort=none&dir=sideways');
    expect(invalid.eligibility).toBe('all');
    expect(invalid.type).toBe('all');
    expect(invalid.escalation).toBe('all');
    expect(invalid.sort).toBe('scenario');
    expect(invalid.dir).toBe('asc');
  });

  it('maps report outcome classifications and renders unknown values in text-3', () => {
    expect(formatReportOutcome('autonomous_success').markerColor).toBe('green');
    expect(formatReportOutcome('autonomous_failed').markerColor).toBe('red');
    expect(formatReportOutcome('escalated').markerColor).toBe('neutral');
    expect(formatReportOutcome('manually_resolved').markerColor).toBe('green');
    expect(formatReportOutcome('incomplete').markerColor).toBe('neutral');
    expect(formatReportOutcome('timed_out').markerColor).toBe('red');
    expect(formatReportOutcome('excluded').textClass).toBe('text-text-3');
    expect(formatReportOutcome('unknown_custom_outcome').textClass).toBe('text-text-3');
  });
});

