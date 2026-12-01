import { describe, it, expect } from 'vitest';
import { parseUtcTimestamp, formatLocalTime, formatLocalDateTime } from '../dateTime';
import { formatUserFriendlyEventTitle } from '../statusMapping';

describe('dateTime UTC parsing and local formatting', () => {
  it('treats naive ISO strings and Z strings identically as UTC', () => {
    const withZ = parseUtcTimestamp('2026-11-30T17:44:01.532628Z');
    const withoutZ = parseUtcTimestamp('2026-11-30T17:44:01.532628');
    expect(withZ).not.toBeNull();
    expect(withoutZ).not.toBeNull();
    expect(withZ!.getTime()).toBe(withoutZ!.getTime());
  });

  it('formats invalid or empty timestamps as dash', () => {
    expect(formatLocalTime(null)).toBe('—');
    expect(formatLocalDateTime('')).toBe('—');
  });

  it('maps internal event types to clear user-facing titles', () => {
    expect(
      formatUserFriendlyEventTitle('defender_proposal', 'defender_a', 'proposed', 'raw')
    ).toBe('Prepared repair option A');
    expect(
      formatUserFriendlyEventTitle('attacker_analysis', 'attacker', 'passed', 'raw')
    ).toBe('Checked whether the issue could be exploited');
    expect(
      formatUserFriendlyEventTitle('run_failed', 'system', 'failed', 'raw')
    ).toBe('Execution stopped because of an error');
  });
});
