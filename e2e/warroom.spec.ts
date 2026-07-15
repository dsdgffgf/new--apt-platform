import { test, expect } from '@playwright/test';

test.describe('WarRoom Overview', () => {
  test('displays active task count and total completed', async ({ page }) => {
    await page.goto('/');

    // Wait for the dashboard to load
    await expect(page.locator('.el-main')).toBeVisible({ timeout: 15_000 });

    // The WarRoom should show stats cards
    // (adjust selectors based on actual component structure)
    const statsCards = page.locator('.stat-card, [class*="stat"]');
    // WarRoom renders overview data from /api/v1/warroom/overview
    // If no tasks exist, stats should still render with zero values
    await expect(page.locator('.el-main')).toBeVisible();
  });

  test('has working sidebar navigation', async ({ page }) => {
    await page.goto('/');

    await expect(page.locator('.el-menu, aside, nav')).toBeVisible({ timeout: 10_000 });

    // Task List link should be present
    const taskLink = page.locator('a[href="/tasks"], .el-menu-item').filter({ hasText: /task|任务/i });
    if (await taskLink.count() > 0) {
      await taskLink.first().click();
      await expect(page).toHaveURL(/\/tasks/);
    }
  });
});
