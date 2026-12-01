import { test, expect } from '@playwright/test';
import * as path from 'path';

const WORKSPACE_ROOT = path.resolve(process.cwd(), '..');
const SCREENSHOTS_DIR = path.join(WORKSPACE_ROOT, 'docs', 'screenshots');

test.describe('AegisCI Report Screen & 4-Module Integration E2E', () => {
  test('1. Navigation across all four modules and Report benchmark metrics + definition disclosure', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/');

    const nav = page.getByRole('navigation', { name: 'Main Navigation' });
    await expect(nav.getByRole('link', { name: 'Start' })).toBeVisible();
    await expect(nav.getByRole('link', { name: 'Live execution' })).toBeVisible();
    await expect(nav.getByRole('link', { name: 'Escalations' })).toBeVisible();
    await expect(nav.getByRole('link', { name: 'Report' })).toBeVisible();

    // Navigate to Report
    await nav.getByRole('link', { name: 'Report' }).click();
    await expect(page).toHaveURL(/\/report\?evaluation=phase4_v2_1794252378/);
    await expect(page.getByRole('heading', { name: 'Report', exact: true })).toBeVisible();

    // Real Phase 4 v2 metrics rendered
    await expect(page.getByText('AUTONOMOUS REMEDIATION YIELD')).toBeVisible();
    await expect(page.getByText('10 of 11 (90.9%)').first()).toBeVisible();
    await expect(page.getByText('8 of 11 (72.7%)').first()).toBeVisible();

    // Open metric Definition disclosure
    const defBtn = page.getByRole('button', { name: 'Definition' }).first();
    await defBtn.click();
    await expect(defBtn).toHaveAttribute('aria-expanded', 'true');
    await expect(page.getByText('total_successful / eligible_scenarios')).toBeVisible();

    // Capture selected evaluation with metrics (1440px & 390px)
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_metrics_1440.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    const overflowMetrics = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(overflowMetrics).toBe(false);
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_metrics_390.png'), fullPage: true });
  });

  test('2. Scenario results table filtering, sorting, representative evidence, retry chart, and baseline unavailable', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/report?evaluation=phase4_v2_1794252378');
    await expect(page.getByText('SCENARIO RESULTS', { exact: true })).toBeVisible();

    // Filter by type=security
    await page.getByLabel('Filter by type').selectOption('security');
    await expect(page).toHaveURL(/type=security/);

    // Sort by Attempts
    await page.getByRole('button', { name: /Attempts/i }).click();
    await expect(page).toHaveURL(/sort=attempts/);

    // Add first scenario to representative evidence
    await page.getByRole('button', { name: 'Show evidence' }).first().click();
    await expect(page).toHaveURL(/evidence=/);
    await expect(page.getByRole('button', { name: 'Inspect evidence ↗' }).first()).toBeVisible();

    // Screenshot: scenario results table with filters
    const tableSection = page.getByRole('region', { name: 'Scenario results' });
    await tableSection.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_table_1440.png') });

    // Screenshot: retry chart
    const retrySection = page.getByRole('region', { name: 'Retry and convergence analysis' });
    await retrySection.scrollIntoViewIfNeeded();
    await expect(page.getByText(/Scenarios by convergence attempt, n = 11/)).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_retry_1440.png') });

    // Screenshot: baseline unavailable state
    const baselineSection = page.getByRole('region', { name: 'Baseline comparison' });
    await baselineSection.scrollIntoViewIfNeeded();
    await expect(page.getByText('Baseline comparison is unavailable for this evaluation.')).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_baseline_unavailable_1440.png') });

    // Verify 390px filtered table overflow = false & capture 390px table
    await page.setViewportSize({ width: 390, height: 844 });
    const overflowFiltered = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(overflowFiltered).toBe(false);
    await tableSection.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_table_390.png') });
  });

  test('3. PDF export downloads real PDF and updates status to PDF generated.', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/report?evaluation=phase4_v2_1794252378');
    await expect(page.getByRole('button', { name: 'Export PDF' })).toBeEnabled();

    const downloadPromise = page.waitForEvent('download');
    await page.getByRole('button', { name: 'Export PDF' }).click();
    const download = await downloadPromise;
    expect(download.suggestedFilename()).toContain('phase4_v2_1794252378');
    await expect(page.getByText('PDF generated.')).toBeVisible({ timeout: 15000 });

    const exportSection = page.getByRole('region', { name: 'Export report' });
    await exportSection.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_export_1440.png') });
    await page.setViewportSize({ width: 390, height: 844 });
    await exportSection.scrollIntoViewIfNeeded();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_export_390.png') });
  });

  test('4. Operational aggregate scope, invalid/unknown IDs, no-data state, and copy audit', async ({ page }) => {
    // Invalid evaluation ID -> 422
    await page.goto('/report?evaluation=bad!eval');
    await expect(page.getByText('This evaluation ID is not valid.')).toBeVisible();

    // Unknown evaluation ID -> 404
    await page.goto('/report?evaluation=nonexistent_eval_999');
    await expect(page.getByText('Evaluation not found.')).toBeVisible();

    // Empty evaluations state
    await page.route('**/api/reports/evaluations', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ evaluations: [] }),
      });
    });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/report');
    await expect(page.getByText('No evaluation records.')).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_empty_1440.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'report_empty_390.png'), fullPage: true });

    // Copy audit on real benchmark view
    await page.unroute('**/api/reports/evaluations');
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/report?evaluation=phase4_v2_1794252378');
    await expect(page.getByText('AUTONOMOUS REMEDIATION YIELD')).toBeVisible();

    const bodyText = await page.locator('body').innerText();
    const forbidden = [/\bphase\b/i, /\bmodule\b/i, /\bmock\b/i, /\blorem\b/i, /\bdemo\b/i, /\bsample\b/i];
    for (const pattern of forbidden) {
      expect(bodyText).not.toMatch(pattern);
    }
  });
});

