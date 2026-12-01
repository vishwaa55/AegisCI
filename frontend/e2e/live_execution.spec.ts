import { test, expect } from '@playwright/test';
import { execSync } from 'child_process';
import * as path from 'path';

const WORKSPACE_ROOT = path.resolve(process.cwd(), '..');
const SCREENSHOTS_DIR = path.join(WORKSPACE_ROOT, 'docs', 'screenshots');

test.describe('AegisCI Live Execution E2E', () => {
  test.beforeAll(() => {
    // Re-seed clean test runs before running tests
    execSync('.\\venv\\Scripts\\python.exe backend/scripts/seed_live_test_runs.py', {
      cwd: WORKSPACE_ROOT,
      stdio: 'inherit',
    });
  });

  test('1. Opening a run from Start loads that run ID and navigates to /live?run=', async ({ page }) => {
    await page.goto('/');

    // Click on the test_run_functional_completed row in Recent runs
    const runRow = page.getByRole('cell', { name: 'test_run_functional_completed' }).first();
    await expect(runRow).toBeVisible();
    await runRow.click();

    // URL should have ?run=test_run_functional_completed
    await expect(page).toHaveURL(/run=test_run_functional_completed/);

    // Click "View live execution →" button in selected run panel
    const viewLiveBtn = page.getByRole('button', { name: /View live execution/i });
    await expect(viewLiveBtn).toBeVisible();
    await viewLiveBtn.click();

    // Should navigate to /live?run=test_run_functional_completed
    await expect(page).toHaveURL(/\/live\?run=test_run_functional_completed/);
    await expect(page.getByText('test_run_functional_completed')).toBeVisible();
    await expect(page.getByText('octocat/Hello-World')).toBeVisible();
  });

  test('2. Real-time polling renders newly recorded events without a reload', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/live?run=test_run_running');

    // Wait for initial 4 events to appear
    await expect(page.getByText('CI build failure received')).toBeVisible();
    await expect(page.getByText('Diagnosis completed')).toBeVisible();

    // Outcome panel must NOT appear for a running run
    await expect(page.getByText('END OF STREAM')).not.toBeVisible();

    // Footer must show Live
    await expect(page.locator('footer').getByText('Live')).toBeVisible();

    // Capture screenshots of running state (1440px and 390px)
    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_running_1440.png'),
      fullPage: true,
    });

    await page.setViewportSize({ width: 390, height: 844 });
    const hasOverflow = await page.evaluate(() => {
      return document.documentElement.scrollWidth > document.documentElement.clientWidth;
    });
    expect(hasOverflow).toBe(false);
    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_running_390.png'),
      fullPage: true,
    });

    await page.setViewportSize({ width: 1440, height: 900 });

    // Write a new event using the real backend record_execution_event function
    const pythonCmd = `.\\venv\\Scripts\\python.exe -c "from backend.services.event_recorder import record_execution_event; record_execution_event(run_id='test_run_running', event_type='fix_proposed', stage='proposal', agent='FixProposer', attempt=1, status='proposed', title='Live streamed candidate patch', summary='New event emitted dynamically during test.')"`;
    execSync(pythonCmd, { cwd: WORKSPACE_ROOT });

    // Wait for polling (2.5s interval) to render the new event without reload
    await expect(page.getByText('Live streamed candidate patch')).toBeVisible({ timeout: 8000 });
    await expect(page.getByText('05 EVENTS')).toBeVisible();
  });

  test('3. Expand, collapse, diff expansion, and outcome panel for completed functional run', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/live?run=test_run_functional_completed');

    // Outcome panel appears for terminal run
    await expect(page.getByText('END OF STREAM · 08 / 08')).toBeVisible();
    await expect(page.getByRole('heading', { name: 'Completed', exact: true })).toBeVisible();
    await expect(page.getByRole('link', { name: /Open pull request/i })).toBeVisible();

    // Footer must show Final (never Live)
    await expect(page.locator('footer').getByText('Final')).toBeVisible();
    await expect(page.locator('footer').getByText('Live')).not.toBeVisible();

    // Expand the Patch proposed row
    const patchRow = page.getByRole('button', { name: /Patch proposed/i });
    await expect(patchRow).toHaveAttribute('aria-expanded', 'false');
    await patchRow.click();
    await expect(patchRow).toHaveAttribute('aria-expanded', 'true');

    // Verify diff viewer renders with line numbers and additions/deletions
    await expect(page.getByTitle('src/calculator.py')).toBeVisible();
    await expect(page.getByText('+4')).toBeVisible();
    await expect(page.getByText('−1')).toBeVisible();

    // Capture screenshots of completed functional run with patch expanded (1440px and 390px)
    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_functional_completed_1440.png'),
      fullPage: true,
    });

    await page.setViewportSize({ width: 390, height: 844 });
    const hasOverflow = await page.evaluate(() => {
      return document.documentElement.scrollWidth > document.documentElement.clientWidth;
    });
    expect(hasOverflow).toBe(false);
    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_functional_completed_390.png'),
      fullPage: true,
    });

    // Collapse row
    await patchRow.click();
    await expect(patchRow).toHaveAttribute('aria-expanded', 'false');
  });

  test('4. Completed security run displays deterministic validation gates and judge decision', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/live?run=test_run_security_completed');

    await expect(page.getByText('END OF STREAM · 09 / 09')).toBeVisible();

    // Expand Judge evaluation event to show deterministic gates and test counts
    const judgeRow = page.getByRole('button', { name: /Judge evaluation approved/i });
    await judgeRow.click();
    await expect(page.getByText('Deterministic Security Gates')).toBeVisible();
    await expect(page.getByText('Validated', { exact: true })).toBeVisible();
    await expect(page.getByText('LLM Judge Evaluation')).toBeVisible();

    // Capture screenshots (1440px and 390px)
    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_security_completed_1440.png'),
      fullPage: true,
    });

    await page.setViewportSize({ width: 390, height: 844 });
    const hasOverflow = await page.evaluate(() => {
      return document.documentElement.scrollWidth > document.documentElement.clientWidth;
    });
    expect(hasOverflow).toBe(false);
    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_security_completed_390.png'),
      fullPage: true,
    });
  });

  test('5. Keyboard navigation (Tab & Enter) expands event rows', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/live?run=test_run_functional_completed');

    const firstRow = page.getByRole('button', { name: /CI build failure received/i });
    await firstRow.focus();
    await expect(firstRow).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(firstRow).toHaveAttribute('aria-expanded', 'true');
  });

  test('6. Error states: No run selected, 422 Invalid ID, 404 Run not found, and Feed error', async ({ page }) => {
    // No run selected
    await page.goto('/live');
    await expect(page.getByText('No run selected.')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Go to Start' })).toBeVisible();

    // Invalid ID (422)
    await page.goto('/live?run=!!invalid!!');
    await expect(page.getByText('This run ID is not valid.')).toBeVisible();

    // Unknown run (404)
    await page.goto('/live?run=nonexistent_run_99999');
    await expect(page.getByText('Run not found.')).toBeVisible();

    // Feed error state: intercept /api/runs/test_run_running/events with 500 to trigger 5 consecutive failures
    // Wait: to trigger fast in test without waiting 5 * 2.5s-10s, we can mock 500 on /api/runs/test_run_running
    // or wait for backoff? Wait: 5 consecutive failures with 2.5s + 5s + 10s + 10s = ~27.5s, which is within 45s timeout!
    // Let's intercept with 500 and let it fail, or test with fast backoff.
    let failCount = 0;
    await page.route('**/api/runs/test_run_running**', async (route) => {
      failCount++;
      await route.fulfill({ status: 503, body: 'Service Unavailable' });
    });

    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/live?run=test_run_running');
    await expect(page.getByText('Event feed unavailable.')).toBeVisible({ timeout: 35000 });
    await expect(page.getByRole('button', { name: 'Retry' })).toBeVisible();

    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_feed_error_1440.png'),
      fullPage: true,
    });

    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({
      path: path.join(SCREENSHOTS_DIR, 'live_feed_error_390.png'),
      fullPage: true,
    });
  });

  test('7. Copy audit: no forbidden terms in visible text', async ({ page }) => {
    await page.goto('/live?run=test_run_functional_completed');
    await expect(page.getByText('END OF STREAM')).toBeVisible();

    const bodyText = await page.locator('body').innerText();
    const forbidden = [/\bphase\b/i, /\bmodule\b/i, /\bmock\b/i, /\blorem\b/i, /\bdemo\b/i, /\bsample\b/i];

    for (const pattern of forbidden) {
      expect(bodyText).not.toMatch(pattern);
    }
  });
});
