import { describe, it, expect } from 'vitest';
import { parseRepository, validateBranch } from '../parser';

describe('parseRepository', () => {
  it('accepts valid owner/repo', () => {
    const res = parseRepository('vishwaa55/AegisCI');
    expect(res.valid).toBe(true);
    expect(res.normalized).toBe('vishwaa55/AegisCI');
    expect(res.branchFromUrl).toBeUndefined();
  });

  it('accepts https://github.com/owner/repo with trailing slash and .git', () => {
    const res1 = parseRepository('https://github.com/owner/repo/');
    expect(res1.valid).toBe(true);
    expect(res1.normalized).toBe('owner/repo');

    const res2 = parseRepository('https://github.com/owner/repo.git');
    expect(res2.valid).toBe(true);
    expect(res2.normalized).toBe('owner/repo');
  });

  it('accepts tree branch URL and extracts branch', () => {
    const res = parseRepository('https://github.com/owner/repo/tree/feature/my-branch');
    expect(res.valid).toBe(true);
    expect(res.normalized).toBe('owner/repo');
    expect(res.branchFromUrl).toBe('feature/my-branch');
  });

  it('rejects other hosts', () => {
    const res = parseRepository('https://gitlab.com/owner/repo');
    expect(res.valid).toBe(false);
    expect(res.error).toBeDefined();
  });

  it('rejects query strings and whitespace', () => {
    expect(parseRepository('https://github.com/owner/repo?ref=main').valid).toBe(false);
    expect(parseRepository('owner/repo ').valid).toBe(false);
    expect(parseRepository('owner /repo').valid).toBe(false);
  });

  it('rejects invalid owner names', () => {
    expect(parseRepository('-badowner/repo').valid).toBe(false);
    expect(parseRepository('badowner-/repo').valid).toBe(false);
  });

  it('rejects invalid repo names like . and ..', () => {
    expect(parseRepository('owner/.').valid).toBe(false);
    expect(parseRepository('owner/..').valid).toBe(false);
  });
});

describe('validateBranch', () => {
  it('accepts standard branch names', () => {
    expect(validateBranch('main').valid).toBe(true);
    expect(validateBranch('feature/add-login').valid).toBe(true);
    expect(validateBranch('v1.0.0').valid).toBe(true);
  });

  it('rejects empty, spaces, and forbidden characters', () => {
    expect(validateBranch('').valid).toBe(false);
    expect(validateBranch('feature branch').valid).toBe(false);
    expect(validateBranch('feature..branch').valid).toBe(false);
    expect(validateBranch('feature~branch').valid).toBe(false);
    expect(validateBranch('feature^branch').valid).toBe(false);
    expect(validateBranch('feature:branch').valid).toBe(false);
  });

  it('rejects invalid starting or ending tokens', () => {
    expect(validateBranch('-feature').valid).toBe(false);
    expect(validateBranch('/feature').valid).toBe(false);
    expect(validateBranch('feature/').valid).toBe(false);
    expect(validateBranch('feature.lock').valid).toBe(false);
  });
});

