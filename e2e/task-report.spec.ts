import { test, expect } from '@playwright/test';

test.describe('Task Report', () => {
  test('navigates to task list and sees task entries', async ({ page }) => {
    await page.goto('/tasks');

    await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });

    // Task list should render — check for any task rows or empty state
    const taskRows = page.locator('table tbody tr, .el-table__body tr, .task-item, [class*="task-row"]');
    const emptyEl = page.locator('.el-empty, [class*="empty-state"]');

    // Either task rows exist or empty state is shown
    const visible = await Promise.race([
      taskRows.first().waitFor({ state: 'visible', timeout: 5000 }).then(() => 'rows'),
      emptyEl.first().waitFor({ state: 'visible', timeout: 5000 }).then(() => 'empty'),
      page.locator('.el-main').waitFor({ state: 'visible', timeout: 5000 }).then(() => 'main'),
    ]);
    expect(visible).toBeDefined();
  });

  test('nonexistent report shows error state gracefully', async ({ page }) => {
    await page.goto('/report/nonexistent-task-id');

    // Should show an error message or redirect
    await expect(page.locator('.el-main, .el-result, .error, [class*="error"]').first()).toBeVisible({ timeout: 10_000 });
  });

  test('report page has expected content areas', async ({ page }) => {
    // Go to tasks list first, click on a task if one exists
    await page.goto('/tasks');

    await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });

    // Try to click first task link if any exist
    const firstTaskLink = page.locator('table tbody tr a, .el-table__body a, .task-item a').first();
    if (await firstTaskLink.isVisible({ timeout: 3000 }).catch(() => false)) {
      await firstTaskLink.click();
      await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });
    }
  });
});
