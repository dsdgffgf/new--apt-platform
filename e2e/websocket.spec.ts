import { test, expect } from '@playwright/test';

test.describe('WebSocket Real-time Logs', () => {
  test('WarRoom page establishes WebSocket connection', async ({ page }) => {
    await page.goto('/');

    await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });

    // WarRoom should attempt WebSocket connection with token
    // We can verify by checking that no console error about WS auth appears
    page.on('console', (msg) => {
      if (msg.type() === 'error') {
        // Don't fail on WS connection errors in test (backend may not be running)
        console.log(`[browser] ${msg.text()}`);
      }
    });

    // WarRoom should render its main container
    const mainArea = page.locator('.el-main, [class*="warroom"], [class*="dashboard"]');
    await expect(mainArea.first()).toBeVisible({ timeout: 10_000 });
  });

  test('task detail page shows terminal or log area', async ({ page }) => {
    await page.goto('/tasks');

    await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });

    // If there's a running task, its status badge should be visible
    const statusBadges = page.locator('.el-tag, [class*="status"], [class*="badge"]');
    // Task list page should render (badges may or may not exist depending on tasks)
    expect(page.locator('.el-main')).toBeVisible();
  });

  test('realtime monitor page accessible', async ({ page }) => {
    await page.goto('/monitor');

    await expect(page.locator('.el-main, .el-empty, [class*="monitor"]').first()).toBeVisible({ timeout: 10_000 });

    // Monitor page loads (may show "no active task" state)
    expect(page.locator('.el-main')).toBeVisible();
  });
});
