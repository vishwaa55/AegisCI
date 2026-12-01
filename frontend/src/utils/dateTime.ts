/**
 * Shared UTC parsing and browser-local timezone formatting utilities.
 * Never hardcodes a timezone; always uses the browser's detected local timezone.
 */

export function parseUtcTimestamp(raw: string | null | undefined): Date | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  // If ISO timestamp has no explicit timezone offset or 'Z', treat it as UTC.
  const hasTz = /(?:Z|[+-]\d{2}:?\d{2})$/i.test(trimmed);
  const normalized = hasTz ? trimmed : `${trimmed}Z`;
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) {
    const fallback = new Date(trimmed);
    return Number.isNaN(fallback.getTime()) ? null : fallback;
  }
  return d;
}

export function formatLocalTime(raw: string | null | undefined): string {
  const d = parseUtcTimestamp(raw);
  if (!d) return '—';
  return d.toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatLocalDateTime(raw: string | null | undefined): string {
  const d = parseUtcTimestamp(raw);
  if (!d) return '—';
  return d.toLocaleString([], {
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function formatLocalDateTimeParts(raw: string | null | undefined): {
  date: string;
  time: string;
} {
  const d = parseUtcTimestamp(raw);
  if (!d) return { date: '—', time: '' };
  return {
    date: d.toLocaleDateString([], { month: 'short', day: '2-digit' }),
    time: d.toLocaleTimeString([], {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    }),
  };
}
