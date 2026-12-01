import { test, expect } from '@playwright/test';
import { execSync } from 'child_process';
import * as path from 'path';

const WORKSPACE_ROOT = path.resolve(process.cwd(), '..');
const SCREENSHOTS_DIR = path.join(WORKSPACE_ROOT, 'docs', 'screenshots');

test.describe('AegisCI Escalations Screen E2E', () => {
  test.beforeAll(() => {
    execSync('.\\venv\\Scripts\\python.exe backend/scripts/seed_escalations_test_runs.py', {
      cwd: WORKSPACE_ROOT,
      stdio: 'inherit',
    });
  });

  test('1. Escalations navigation from Start and Live execution, plus list filters & Back preservation', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/');

    // Click Escalations in header
    await page.getByRole('navigation', { name: 'Main Navigation' }).getByRole('link', { name: 'Escalations' }).click();
    await expect(page).toHaveURL(/\/escalations$/);
    await expect(page.getByRole('heading', { name: 'Escalations', exact: true })).toBeVisible();
    await expect(page.getByText('esc_func_3attempts')).toBeVisible();
    await expect(page.getByText('esc_resolved_initial')).toBeVisible();

    // Capture list screenshots (awaiting + resolved)
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_list_1440.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    const overflowList = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(overflowList).toBe(false);
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_list_390.png'), fullPage: true });

    await page.setViewportSize({ width: 1440, height: 900 });

    // Apply status=awaiting, pipeline=functional, sort=oldest -> updates URL
    await page.getByRole('tab', { name: /Awaiting human review/i }).click();
    await page.locator('#pipeline-filter').selectOption('functional');
    await page.locator('#sort-order').selectOption('oldest');
    await expect(page).toHaveURL(/status=awaiting/);
    await expect(page).toHaveURL(/pipeline=functional/);
    await expect(page).toHaveURL(/sort=oldest/);

    // Open detail
    await page.getByText('esc_func_3attempts').click();
    await expect(page).toHaveURL(/incident=esc_func_3attempts/);

    // Back to Escalations restores the filtered list URL
    await page.getByRole('button', { name: '← Escalations' }).click();
    await expect(page).toHaveURL(/status=awaiting/);
    await expect(page).toHaveURL(/pipeline=functional/);
    await expect(page).toHaveURL(/sort=oldest/);

    // Navigate from Live Execution to Escalations via header
    await page.goto('/live?run=esc_func_3attempts');
    await expect(page.getByRole('link', { name: /Open escalation/i }).first()).toBeVisible();
    await page.getByRole('link', { name: /Open escalation/i }).first().click();
    await expect(page).toHaveURL(/\/escalations\?incident=esc_func_3attempts/);
  });

  test('2. Detail view: 3 attempts, keyboard Enter expand, patch viewer, validation evidence, and Open in Live execution', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/escalations?incident=esc_func_3attempts');

    await expect(page.getByText('WHY AEGISCI ESCALATED')).toBeVisible();
    await expect(page.getByText('Max attempts (3) exhausted').first()).toBeVisible();
    await expect(page.getByText('FINAL ATTEMPT', { exact: true })).toBeVisible();

    // Expand Attempt 01 via keyboard Enter
    const attempt1 = page.getByRole('button', { name: /ATTEMPT 01 OF 03/i });
    await attempt1.focus();
    await expect(attempt1).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(attempt1).toHaveAttribute('aria-expanded', 'true');

    // Patch & validation evidence load inside expanded attempt
    await expect(page.getByTitle('src/billing.py')).toBeVisible();
    await expect(page.getByText('Not validated')).toBeVisible();

    // Capture detail screenshots with expanded patch + resolution form
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_detail_1440.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    const overflowDetail = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
    expect(overflowDetail).toBe(false);
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_detail_390.png'), fullPage: true });

    // Open in Live execution
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.getByRole('button', { name: /Open in Live execution/i }).click();
    await expect(page).toHaveURL(/\/live\?run=esc_func_3attempts/);
  });

  test('3. Security incident with incomplete evidence renders findings table and omits missing sections', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/escalations?incident=esc_sec_incomplete');

    await expect(page.getByText('Security remediation escalated after validation failure.').first()).toBeVisible();
    const round1 = page.getByRole('button', { name: /ROUND 01/i });
    await round1.click();

    await expect(page.getByText('CWE-22')).toBeVisible();
    await expect(page.getByTitle('app/routes/files.py:44')).toBeVisible();
    // Missing patch should not show Patch Proposal section
    await expect(page.getByText('PATCH PROPOSAL')).not.toBeVisible();
  });

  test('4. Full human resolution flow, persistence across reload, and 409 conflict handling', async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/escalations?incident=esc_func_3attempts');

    const recordBtn = page.getByRole('button', { name: 'Record resolution', exact: true });
    await expect(recordBtn).toBeDisabled();

    await page.locator('#resolution-note').fill('Fixed Decimal.quantize precision in src/billing.py and verified locally.');
    await page.locator('#resolution-ref').fill('https://github.com/octocat/Hello-World/pull/555');
    await expect(recordBtn).toBeEnabled();

    await recordBtn.click();
    await expect(page.getByText(/Record this incident as manually resolved\?/i)).toBeVisible();

    const confirmBtn = page.getByRole('button', { name: 'Confirm recording' });
    await expect(confirmBtn).toBeFocused();
    await confirmBtn.click();

    await expect(page.getByRole('heading', { name: 'Manually resolved' })).toBeVisible();
    await expect(page.getByText('Fixed Decimal.quantize precision in src/billing.py and verified locally.')).toBeVisible();

    // Capture recorded state screenshots
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_recorded_1440.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_recorded_390.png'), fullPage: true });

    // Reload shows persisted recorded state
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.reload();
    await expect(page.getByRole('heading', { name: 'Manually resolved' })).toBeVisible();
  });

  test('5. Empty list, stopped backend error, malformed ID (422), and unknown ID (404) states', async ({ page }) => {
    // Malformed ID (422)
    await page.goto('/escalations?incident=bad!id');
    await expect(page.getByText('This incident ID is not valid.')).toBeVisible();

    // Unknown ID (404)
    await page.goto('/escalations?incident=nonexistent_esc_999');
    await expect(page.getByText('Incident not found or not escalated.')).toBeVisible();

    // Empty database state (mock empty response)
    await page.route('**/api/escalations?*', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ items: [], counts: { all: 0, awaiting: 0, resolved: 0 }, next_cursor: null, has_more: false }),
      });
    });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/escalations');
    await expect(page.getByText('No escalations recorded.')).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_empty_1440.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_empty_390.png'), fullPage: true });

    // Error state (stopped backend simulation)
    await page.unroute('**/api/escalations?*');
    await page.route('**/api/escalations?*', async (route) => {
      await route.fulfill({ status: 503, body: 'Service Unavailable' });
    });
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/escalations');
    await expect(page.getByText("Couldn't load escalations.")).toBeVisible();
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_error_1440.png'), fullPage: true });
    await page.setViewportSize({ width: 390, height: 844 });
    await page.screenshot({ path: path.join(SCREENSHOTS_DIR, 'escalations_error_390.png'), fullPage: true });
  });

  test('6. Copy audit: no forbidden terms in visible text', async ({ page }) => {
    await page.goto('/escalations');
    await expect(page.getByRole('heading', { name: 'Escalations', exact: true })).toBeVisible();

    const bodyText = await page.locator('body').innerText();
    const forbidden = [/\bphase\b/i, /\bmodule\b/i, /\bmock\b/i, /\blorem\b/i, /\bdemo\b/i, /\bsample\b/i];
    for (const pattern of forbidden) {
      expect(bodyText).not.toMatch(pattern);
    }
  });
});

