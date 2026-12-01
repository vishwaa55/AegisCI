import React, { useState } from 'react';
import { parseRepository, validateBranch } from '../utils/parser';
import { api } from '../api/client';
import { ValidationSuccessResponse } from '../types';

interface RepositoryPanelProps {
  repositoryInput: string;
  branchInput: string;
  onRepositoryChange: (val: string) => void;
  onBranchChange: (val: string) => void;
  validationData: ValidationSuccessResponse | null;
  onValidationComplete: (data: ValidationSuccessResponse | null) => void;
}

export const RepositoryPanel: React.FC<RepositoryPanelProps> = ({
  repositoryInput,
  branchInput,
  onRepositoryChange,
  onBranchChange,
  validationData,
  onValidationComplete,
}) => {
  const [isValidating, setIsValidating] = useState<boolean>(false);
  const [repoError, setRepoError] = useState<string | null>(null);
  const [branchError, setBranchError] = useState<string | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);

  const handleRepoChange = (val: string) => {
    onRepositoryChange(val);
    if (repoError) {
      setRepoError(null);
    }
    if (validationData || apiError) {
      onValidationComplete(null);
      setApiError(null);
    }
  };

  const handleBranchChange = (val: string) => {
    onBranchChange(val);
    if (branchError) {
      setBranchError(null);
    }
    if (validationData || apiError) {
      onValidationComplete(null);
      setApiError(null);
    }
  };

  const handleRepoBlur = () => {
    if (!repositoryInput.trim()) {
      setRepoError(null);
      return;
    }
    const res = parseRepository(repositoryInput);
    if (!res.valid) {
      setRepoError(res.error || 'Invalid repository');
    } else {
      setRepoError(null);
      if (res.branchFromUrl && res.branchFromUrl !== branchInput) {
        onBranchChange(res.branchFromUrl);
      }
      if (res.normalized && res.normalized !== repositoryInput) {
        onRepositoryChange(res.normalized);
      }
    }
  };

  const handleBranchBlur = () => {
    if (!branchInput.trim()) {
      setBranchError('Branch cannot be empty.');
      return;
    }
    const res = validateBranch(branchInput);
    if (!res.valid) {
      setBranchError(res.error || 'Invalid branch');
    } else {
      setBranchError(null);
    }
  };

  const handleValidate = async (e: React.FormEvent) => {
    e.preventDefault();
    setApiError(null);

    const parsedRepo = parseRepository(repositoryInput);
    if (!parsedRepo.valid) {
      setRepoError(parsedRepo.error || 'Invalid repository');
      return;
    }
    setRepoError(null);

    const effectiveBranch = parsedRepo.branchFromUrl || branchInput.trim() || 'main';
    const parsedBranch = validateBranch(effectiveBranch);
    if (!parsedBranch.valid) {
      setBranchError(parsedBranch.error || 'Invalid branch');
      return;
    }
    setBranchError(null);

    if (parsedRepo.branchFromUrl && parsedRepo.branchFromUrl !== branchInput) {
      onBranchChange(parsedRepo.branchFromUrl);
    }

    setIsValidating(true);
    try {
      const result = await api.validateRepository(parsedRepo.normalized!, effectiveBranch);
      onValidationComplete(result);
    } catch (err: any) {
      onValidationComplete(null);
      setApiError(err.message || 'Validation failed.');
    } finally {
      setIsValidating(false);
    }
  };

  const formatCheckedAt = (isoStr: string) => {
    try {
      const d = new Date(isoStr);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    } catch {
      return isoStr;
    }
  };

  return (
    <section className="bg-surface border border-line p-6 sm:p-8">
      {/* Title & Short Helper Copy */}
      <div className="mb-6 space-y-1">
        <h2 className="text-[24px] font-semibold tracking-[-0.02em] text-text">
          Repository
        </h2>
        <p className="text-[16px] text-text-2">
          Configure the target repository and branch.
        </p>
      </div>

      <form onSubmit={handleValidate} className="space-y-6">
        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          {/* Repository Input */}
          <div className="md:col-span-6 space-y-2">
            <label htmlFor="repo-input" className="block telemetry text-text-2">
              Repository
            </label>
            <input
              id="repo-input"
              type="text"
              value={repositoryInput}
              onChange={(e) => handleRepoChange(e.target.value)}
              onBlur={handleRepoBlur}
              placeholder="owner/repo or https://github.com/owner/repo"
              className={`w-full h-11 bg-raised border text-[14px] text-text rounded-[4px] px-3 font-mono placeholder:text-text-3 outline-none transition-colors duration-150 ${
                repoError
                  ? 'border-signal-red focus:border-signal-red'
                  : 'border-line focus:border-line-strong focus:ring-1 focus:ring-signal-blue'
              }`}
            />
            {repoError && (
              <p className="telemetry text-signal-red text-[11px] mt-1">{repoError}</p>
            )}
          </div>

          {/* Branch Input */}
          <div className="md:col-span-4 space-y-2">
            <label htmlFor="branch-input" className="block telemetry text-text-2">
              Branch
            </label>
            <input
              id="branch-input"
              type="text"
              value={branchInput}
              onChange={(e) => handleBranchChange(e.target.value)}
              onBlur={handleBranchBlur}
              placeholder="main"
              className={`w-full h-11 bg-raised border text-[14px] text-text rounded-[4px] px-3 font-mono placeholder:text-text-3 outline-none transition-colors duration-150 ${
                branchError
                  ? 'border-signal-red focus:border-signal-red'
                  : 'border-line focus:border-line-strong focus:ring-1 focus:ring-signal-blue'
              }`}
            />
            {branchError && (
              <p className="telemetry text-signal-red text-[11px] mt-1">{branchError}</p>
            )}
          </div>

          {/* Validate Button */}
          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={isValidating || !repositoryInput.trim() || Boolean(repoError)}
              className="w-full h-11 bg-raised hover:bg-line-strong text-text border border-line rounded-[4px] telemetry transition-colors duration-150 cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
            >
              {isValidating ? 'Validating' : 'Validate'}
            </button>
          </div>
        </div>

        {/* Validation Results Key/Value Block */}
        {validationData ? (
          <div className="pt-6 border-t border-line">
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-4">
              <div>
                <span className="block telemetry text-text-3 mb-1">Repository</span>
                <span className="telemetry text-text break-all">{validationData.repository}</span>
              </div>
              <div>
                <span className="block telemetry text-text-3 mb-1">Visibility</span>
                <span className="telemetry text-text capitalize">{validationData.visibility}</span>
              </div>
              <div>
                <span className="block telemetry text-text-3 mb-1">Access</span>
                <span className="telemetry text-signal-green">
                  {validationData.accessible ? 'Accessible' : 'Denied'}
                </span>
              </div>
              <div>
                <span className="block telemetry text-text-3 mb-1">Branch</span>
                <span className="telemetry text-signal-green">
                  {validationData.branch_exists ? 'Confirmed' : 'Missing'}
                </span>
              </div>
              <div>
                <span className="block telemetry text-text-3 mb-1">Checked at</span>
                <span className="telemetry text-text-2">{formatCheckedAt(validationData.checked_at)}</span>
              </div>
            </div>
          </div>
        ) : apiError ? (
          <div className="pt-4 border-t border-line">
            <div className="telemetry text-signal-red">{apiError}</div>
          </div>
        ) : (
          <div className="pt-4 border-t border-line">
            <span className="telemetry text-text-3">Not validated</span>
          </div>
        )}
      </form>
    </section>
  );
};
