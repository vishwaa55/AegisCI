import { describe, it, expect } from 'vitest';
import { formatStatus } from '../statusMapping';

describe('formatStatus', () => {
  it('maps known backend enum values to proper labels', () => {
    expect(formatStatus('pending').label).toBe('Pending');
    expect(formatStatus('processing').label).toBe('Processing');
    expect(formatStatus('analyzing').label).toBe('Analyzing');
    expect(formatStatus('patching').label).toBe('Patching');
    expect(formatStatus('resolved').label).toBe('Resolved');
    expect(formatStatus('pr_opened').label).toBe('PR Opened');
    expect(formatStatus('escalated').label).toBe('Escalated');
    expect(formatStatus('ignored_flaky').label).toBe('Ignored Flaky');
    expect(formatStatus('error').label).toBe('Error');
  });

  it('handles case-insensitivity and whitespace', () => {
    expect(formatStatus('  PR_OPENED  ').label).toBe('PR Opened');
    expect(formatStatus('RESOLVED').label).toBe('Resolved');
  });

  it('renders unknown status values in raw text with text-3 class', () => {
    const custom = formatStatus('custom_experimental_state');
    expect(custom.label).toBe('custom_experimental_state');
    expect(custom.textClass).toBe('text-text-3');
  });

  it('renders dash for null or empty values', () => {
    expect(formatStatus(null).label).toBe('-');
    expect(formatStatus('').label).toBe('-');
  });
});
