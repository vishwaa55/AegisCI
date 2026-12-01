import { describe, it, expect } from 'vitest';
import { parseUnifiedDiff, middleTruncate } from '../diffParser';

describe('diffParser', () => {
  it('parses standard unified diff with line numbers and additions/deletions', () => {
    const diff = `--- a/services.py
+++ b/services.py
@@ -10,4 +10,4 @@
 def calculate_total(items):
-    return sum(item.price for item in items)
+    return sum(getattr(item, 'price', 0) for item in items if item is not None)
`;

    const parsed = parseUnifiedDiff(diff);
    expect(parsed.length).toBe(1);
    expect(parsed[0].path).toBe('services.py');
    expect(parsed[0].additions).toBe(1);
    expect(parsed[0].deletions).toBe(1);
    expect(parsed[0].isUnparseable).toBe(false);

    const lines = parsed[0].lines;
    expect(lines.some((l) => l.type === 'hunk-header')).toBe(true);
    expect(lines.some((l) => l.type === 'del' && l.text.includes('sum(item.price'))).toBe(true);
    expect(lines.some((l) => l.type === 'add' && l.text.includes('getattr'))).toBe(true);
  });

  it('marks non-diff arbitrary text as isUnparseable', () => {
    const text = 'Just some log output\nwithout unified diff structure';
    const parsed = parseUnifiedDiff(text);
    expect(parsed.length).toBe(1);
    expect(parsed[0].isUnparseable).toBe(true);
  });

  it('handles empty diff input', () => {
    expect(parseUnifiedDiff('')).toEqual([]);
    expect(parseUnifiedDiff(null)).toEqual([]);
  });

  it('middle truncates long file paths cleanly', () => {
    const longPath = 'experiments/juice_shop/fixtures/test_insecure_deserialization.py';
    const truncated = middleTruncate(longPath, 30);
    expect(truncated.length).toBeLessThanOrEqual(30);
    expect(truncated).toContain('...');
    expect(truncated.startsWith('experim')).toBe(true);
    expect(truncated.endsWith('.py')).toBe(true);
  });
});
