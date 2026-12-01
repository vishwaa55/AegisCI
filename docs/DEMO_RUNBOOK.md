# AegisCI Presentation & Teammate Runbook

## 1. Prerequisites
- Python 3.12+ (`venv`)
- Node.js 20+ & npm 10+
- Git 2.40+
- Semgrep (installed in `.venv`)
- Docker Desktop (optional; AegisCI falls back to isolated temp-directory process sandboxes if Docker daemon is stopped)

## 2. Environment Setup
1. Copy `.env.example` to `.env` and fill in your own credentials:
   - `GROQ_API_KEY` (and `DEFAULT_LLM_PROVIDER=groq`, `GROQ_MODEL=qwen/qwen3.8-27b`)
   - `GITHUB_TOKEN` (fine-grained PAT with `Metadata: Read`, `Actions: Read`, `Contents: Read & Write`, `Pull requests: Read & Write` on the target repository)
2. Install backend dependencies:
   ```powershell
   python -m venv venv
   .\venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
3. Install frontend dependencies:
   ```powershell
   Set-Location frontend
   npm install
   ```

## 3. Startup Commands (Presentation Laptop)
Open two terminals in the `AegisCI` root:

- **Terminal 1 (Backend — Port 8000):**
  ```powershell
  .\venv\Scripts\python.exe -m uvicorn backend.main:app --port 8000
  ```
- **Terminal 2 (Frontend — Port 3001):**
  ```powershell
  Set-Location frontend
  npm run dev
  ```
- Verify health: `http://127.0.0.1:8000/api/health` returns `{"database":"ok","github_auth":"configured"}` and `http://localhost:3001/` loads the Start page.

## 4. Test Commands
- **Backend regression suite (isolated temp SQLite DB):**
  ```powershell
  .\venv\Scripts\python.exe -m pytest backend/tests/test_obs08_baseline_validation.py backend/tests/test_pr_delivery_and_report.py backend/tests/test_obs07_readiness.py backend/tests/test_obs03_06_security_integration.py backend/tests/test_security_pipeline_events.py backend/tests/test_obs01_live_execution.py backend/tests/test_github_ci_intake.py backend/tests/test_specification_contract.py backend/tests/test_phase5_integration_audit.py
  ```
- **Frontend unit tests & production build:**
  ```powershell
  Set-Location frontend
  npm test -- --run
  npm run build
  ```

## 5. Live Demo Checklist (Primary: Security Remediation on `vishwaa55/Testapp2`)
1. Open `http://localhost:3001/` (`Start`).
2. Enter `https://github.com/vishwaa55/Testapp2` and branch `main`, click **Validate**.
3. Select **SECURITY** and click **Start run**.
4. Observe **Live Execution** (`/live?run=<run-id>`): Semgrep scan (`CWE-22` in `app/services/export_service.py`) → Attacker → Defender A / Defender B → Baseline-Aware Judge (`TARGETED_VALIDATION_PASSED_WITH_EXISTING_BASELINE_FAILURES`) → Attacker Retest (`PASS`).
5. Inspect **Code Changes** (Before/After diff) and **Baseline Validation** in the Outcome Panel, then click **Create pull request** to open a Draft PR on `aegisci/<run-id>-security` → `main`.
6. Confirm on GitHub that `main` remains untouched until a human merges the Draft PR.
