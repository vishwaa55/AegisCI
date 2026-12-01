import { test, expect } from '@playwright/test';
import * as path from 'path';

test.describe('AegisCI Start Screen E2E', () => {

  test('1. Malformed input blocks Validate with inline error', async ({ page }) => {
    await page.goto('/');

    const repoInput = page.locator('#repo-input');
    const branchInput = page.locator('#branch-input');
    const validateBtn = page.getByRole('button', { name: 'Validate' });

    // Validate button should be disabled when inputs are empty
    await expect(validateBtn).toBeDisabled();

    // Fill invalid repository format
    await repoInput.fill('invalid-repo-without-slash');
    await branchInput.fill('main');

    // Blur repository input to trigger validation error
    await repoInput.blur();
    const errorText = page.getByText("Expected 'owner/repo' format.");
    await expect(errorText).toBeVisible();
    await expect(validateBtn).toBeDisabled();

    // Fill valid repository format
    await repoInput.fill('octocat/Hello-World');
    await expect(validateBtn).toBeEnabled();
  });

  test('2. Validation result displays key-value details from API', async ({ page }) => {
    // Intercept validate API to verify exact UI rendering
    await page.route('**/api/repositories/validate', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          repository: 'octocat/Hello-World',
          visibility: 'public',
          accessible: true,
          branch_exists: true,
          checked_at: new Date().toISOString(),
        }),
      });
    });

    await page.goto('/');

    await page.locator('#repo-input').fill('octocat/Hello-World');
    await page.locator('#branch-input').fill('main');

    const validateBtn = page.getByRole('button', { name: 'Validate' });
    await validateBtn.click();

    // Verify grid details
    await expect(page.locator('form').getByText('octocat/Hello-World')).toBeVisible();
    await expect(page.getByText('Accessible')).toBeVisible();
    await expect(page.getByText('Confirmed')).toBeVisible();
  });

  test('3. Run now sends correct repository and branch in request body with Idempotency-Key', async ({ page }) => {
    let capturedBody: any = null;
    let capturedHeaders: any = null;

    await page.route('**/api/repositories/validate', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          repository: 'octocat/Hello-World',
          visibility: 'public',
          accessible: true,
          branch_exists: true,
          checked_at: new Date().toISOString(),
        }),
      });
    });

    await page.route('**/api/runs', async (route) => {
      if (route.request().method() === 'POST') {
        capturedBody = JSON.parse(route.request().postData() || '{}');
        capturedHeaders = route.request().headers();
        await route.fulfill({
          status: 202,
          contentType: 'application/json',
          body: JSON.stringify({
            run_id: 'run-test-e2e-12345',
            status: 'queued',
            created_at: new Date().toISOString(),
          }),
        });
      } else {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          body: JSON.stringify({ total: 1, items: [
            {
              run_id: 'run-test-e2e-12345',
              repository: 'octocat/Hello-World',
              branch: 'main',
              run_type: 'manual',
              status: 'queued',
              created_at: new Date().toISOString(),
            }
          ] }),
        });
      }
    });

    await page.goto('/');

    await page.locator('#repo-input').fill('octocat/Hello-World');
    await page.locator('#branch-input').fill('main');
    await page.getByRole('button', { name: 'Validate' }).click();

    // Start run button is now enabled
    const startRunBtn = page.getByRole('button', { name: 'Start run' });
    await expect(startRunBtn).toBeEnabled();
    await startRunBtn.click();

    // Verify request payload matches expected repository and branch
    expect(capturedBody).toMatchObject({
      repository: 'octocat/Hello-World',
      branch: 'main',
    });
    expect(capturedHeaders['idempotency-key']).toBeTruthy();

    // Verify success banner
    await expect(page.getByText('Run run-test-e2e-12345 started.')).toBeVisible();
  });

  test('4. Selecting a run updates ?run= query param and opens detail panel', async ({ page }) => {
    await page.route('**/api/runs?limit=50', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total: 2,
          items: [
            {
              run_id: 'run-alpha-001',
              repository: 'org/alpha-service',
              branch: 'feat/security',
              run_type: 'manual',
              status: 'passed',
              created_at: '2026-11-24T18:00:00Z',
            },
            {
              run_id: 'run-beta-002',
              repository: 'org/beta-service',
              branch: 'main',
              run_type: 'webhook',
              status: 'failed',
              created_at: '2026-11-24T17:30:00Z',
            },
          ],
        }),
      });
    });

    await page.goto('/');

    // Table should show run cell
    const runCell = page.getByRole('cell', { name: 'run-alpha-001' });
    await expect(runCell).toBeVisible();

    // Click on cell
    await runCell.click();

    // Verify URL query param
    await expect(page).toHaveURL(/.*[?&]run=run-alpha-001/);

    // Verify Selected run panel appears with corner brackets and details
    const selectedPanel = page.locator('div.relative.bg-raised');
    await expect(selectedPanel.getByText('Selected run')).toBeVisible();
    await expect(selectedPanel.getByText('org/alpha-service')).toBeVisible();
    await expect(selectedPanel.getByText('Passed')).toBeVisible();
    await expect(page.locator('.border-bracket').first()).toBeVisible();
  });

  test('5. Refresh button refetches runs list', async ({ page }) => {
    const runsList = [
      {
        run_id: 'run-init-001',
        repository: 'org/test-repo',
        branch: 'main',
        run_type: 'manual',
        status: 'in_progress',
        created_at: new Date().toISOString(),
      },
    ];

    await page.route('**/api/runs?limit=50', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total: runsList.length,
          items: runsList,
        }),
      });
    });

    await page.goto('/');
    const runsCount = page.getByTestId('runs-count');
    await expect(runsCount).toHaveText('1');

    // Add a new item to simulate backend update
    runsList.push({
      run_id: 'run-init-002',
      repository: 'org/test-repo-2',
      branch: 'main',
      run_type: 'webhook',
      status: 'passed',
      created_at: new Date().toISOString(),
    });

    const refreshBtn = page.getByRole('button', { name: 'Refresh' });
    await refreshBtn.click();

    await expect(runsCount).toHaveText('2');
  });

  test('6. Backend unreachable status and retry link appear when health check fails', async ({ page }) => {
    await page.route('**/api/health', async (route) => {
      await route.abort();
    });

    await page.goto('/');

    const bannerStatus = page.getByRole('banner').getByText('Backend unreachable');
    await expect(bannerStatus).toBeVisible();
    const retryBtn = page.getByRole('button', { name: 'Retry' });
    await expect(retryBtn).toBeVisible();
  });

  test('7. Screenshots at 1440px and 390px viewports with zero horizontal overflow', async ({ page }) => {
    // Populate realistic UI state for the screenshots
    await page.route('**/api/health', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({ database: 'ok', github_auth: 'configured' }),
      });
    });

    await page.route('**/api/repositories/validate', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          repository: 'kubernetes/kubernetes',
          visibility: 'public',
          accessible: true,
          branch_exists: true,
          checked_at: new Date().toISOString(),
        }),
      });
    });

    await page.route('**/api/monitors?repository=kubernetes/kubernetes&branch=master', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          active: false,
          hook_id: null,
          target_url: null,
        }),
      });
    });

    await page.route('**/api/runs?limit=50', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          total: 4,
          items: [
            {
              run_id: 'run-8849-c120-4e12',
              repository: 'kubernetes/kubernetes',
              branch: 'master',
              run_type: 'manual',
              status: 'in_progress',
              created_at: '2026-11-24T18:15:30Z',
            },
            {
              run_id: 'run-7712-b984-3c89',
              repository: 'kubernetes/kubernetes',
              branch: 'master',
              run_type: 'webhook',
              status: 'passed',
              created_at: '2026-11-24T17:45:10Z',
            },
            {
              run_id: 'run-6601-a472-2b65',
              repository: 'auth-service/core',
              branch: 'feat/oauth',
              run_type: 'webhook',
              status: 'failed',
              created_at: '2026-11-24T16:20:00Z',
            },
            {
              run_id: 'run-5520-f193-1a42',
              repository: 'gateway/ingress',
              branch: 'main',
              run_type: 'manual',
              status: 'timed_out',
              created_at: '2026-11-24T15:10:00Z',
            },
          ],
        }),
      });
    });

    const screenshotDir = path.resolve(process.cwd(), '..', 'docs', 'screenshots');

    // 1440px Desktop Viewport
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.goto('/');

    // Fill and validate to show complete active UI state
    await page.locator('#repo-input').fill('kubernetes/kubernetes');
    await page.locator('#branch-input').fill('master');
    await page.getByRole('button', { name: 'Validate' }).click();

    // Select the first run to display the framed corner brackets panel
    await page.getByRole('cell', { name: 'run-8849-c120-4e12' }).click();
    await page.waitForTimeout(300); // Allow transitions to settle

    await page.screenshot({
      path: path.join(screenshotDir, 'start_1440.png'),
      fullPage: true,
    });

    // 390px Mobile Viewport
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(300);

    // Verify zero horizontal overflow at 390px
    const overflowCheck = await page.evaluate(() => {
      const scrollWidth = document.documentElement.scrollWidth;
      const clientWidth = document.documentElement.clientWidth;
      return {
        scrollWidth,
        clientWidth,
        hasHorizontalOverflow: scrollWidth > clientWidth,
      };
    });

    expect(overflowCheck.hasHorizontalOverflow).toBe(false);

    await page.screenshot({
      path: path.join(screenshotDir, 'start_390.png'),
      fullPage: true,
    });
  });

});
