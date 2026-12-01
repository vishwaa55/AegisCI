export interface ParseRepositoryResult {
  valid: boolean;
  normalized?: string;
  branchFromUrl?: string;
  error?: string;
}

export interface ValidateBranchResult {
  valid: boolean;
  error?: string;
}

/**
 * Validates repository input per specification:
 * - Accept only owner/repo, or https://github.com/owner/repo with optional trailing slash or .git suffix
 * - https://github.com/owner/repo/tree/{branch}, which fills the branch field
 * - Reject other hosts, query strings, extra path segments, and whitespace
 * - Owner: 1 to 39 letters, digits or hyphens. Cannot start or end with a hyphen
 * - Repo: 1 to 100 letters, digits, dots, underscores or hyphens. Not "." or ".."
 * - Normalize to owner/repo, preserving case
 */
export function parseRepository(input: string): ParseRepositoryResult {
  if (!input || typeof input !== 'string') {
    return { valid: false, error: 'Repository cannot be empty.' };
  }

  // Reject whitespace
  if (/\s/.test(input)) {
    return { valid: false, error: 'Repository must not contain whitespace.' };
  }

  const s = input.trim();

  // Reject query strings or fragments
  if (s.includes('?') || s.includes('#')) {
    return { valid: false, error: 'Repository URL must not contain query strings or fragments.' };
  }

  let owner = '';
  let repo = '';
  let branchFromUrl: string | undefined = undefined;

  if (s.startsWith('http://') || s.startsWith('https://')) {
    // Check for https://github.com/owner/repo/tree/{branch}
    const treeMatch = s.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)\/tree\/(.+?)\/?$/);
    if (treeMatch) {
      owner = treeMatch[1];
      repo = treeMatch[2];
      branchFromUrl = treeMatch[3];
    } else {
      const urlMatch = s.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+?)(?:\.git)?\/?$/);
      if (!urlMatch) {
        return {
          valid: false,
          error: "Invalid URL. Only GitHub repositories ('https://github.com/owner/repo') are supported.",
        };
      }
      owner = urlMatch[1];
      repo = urlMatch[2];
    }
  } else {
    const parts = s.split('/');
    if (parts.length !== 2) {
      return { valid: false, error: "Expected 'owner/repo' format." };
    }
    owner = parts[0];
    repo = parts[1].endsWith('.git') ? parts[1].slice(0, -4) : parts[1];
  }

  // Validate Owner: 1 to 39 letters, digits, hyphens. Cannot start or end with a hyphen
  const ownerRegex = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,37}[a-zA-Z0-9])?$/;
  if (!ownerRegex.test(owner)) {
    return {
      valid: false,
      error: `Invalid owner '${owner}'. Must be 1-39 alphanumeric characters or hyphens, not starting or ending with hyphen.`,
    };
  }

  // Validate Repo: 1 to 100 letters, digits, dots, underscores or hyphens. Not "." or ".."
  if (repo === '.' || repo === '..' || !/^[a-zA-Z0-9_.-]{1,100}$/.test(repo)) {
    return {
      valid: false,
      error: `Invalid repository name '${repo}'. Must be 1-100 characters and not '.' or '..'.`,
    };
  }

  return {
    valid: true,
    normalized: `${owner}/${repo}`,
    branchFromUrl,
  };
}

/**
 * Validates branch input per specification:
 * - 1 to 255 characters
 * - No spaces
 * - No ".."
 * - None of the characters ~ ^ : ? * [ or backslash
 * - Must not start with "-" or "/", or end with "/" or ".lock"
 */
export function validateBranch(branch: string): ValidateBranchResult {
  if (!branch || typeof branch !== 'string') {
    return { valid: false, error: 'Branch cannot be empty.' };
  }

  if (branch.length > 255) {
    return { valid: false, error: 'Branch name must not exceed 255 characters.' };
  }

  if (/\s/.test(branch)) {
    return { valid: false, error: 'Branch name must not contain spaces.' };
  }

  if (branch.includes('..')) {
    return { valid: false, error: "Branch name must not contain '..'." };
  }

  if (/[~^:?*\[\\]/.test(branch)) {
    return { valid: false, error: 'Branch contains invalid characters (~ ^ : ? * [ \\).' };
  }

  if (branch.startsWith('-') || branch.startsWith('/')) {
    return { valid: false, error: "Branch must not start with '-' or '/'." };
  }

  if (branch.endsWith('/') || branch.endsWith('.lock')) {
    return { valid: false, error: "Branch must not end with '/' or '.lock'." };
  }

  return { valid: true };
}

