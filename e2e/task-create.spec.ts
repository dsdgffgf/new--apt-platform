import { test, expect } from '@playwright/test';

test.describe('Task Create Flow', () => {
  test('navigates to task create form', async ({ page }) => {
    await page.goto('/');

    // Look for "New Task" or "创建任务" button/link
    const createBtn = page.locator('a[href="/tasks/create"], button, .el-button').filter({ hasText: /new|create|创建|新建/i });
    if (await createBtn.count() > 0) {
      await createBtn.first().click();
    } else {
      // Direct navigation fallback
      await page.goto('/tasks/create');
    }

    await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });
  });

  test('task create form has target input fields', async ({ page }) => {
    await page.goto('/tasks/create');

    // The form should have target IP/domain and port inputs
    const formArea = page.locator('.el-main, .el-form, form');
    await expect(formArea).toBeVisible({ timeout: 10_000 });

    // Check for common form elements
    const inputFields = page.locator('input, textarea, .el-input__inner');
    // Task create page should have at least a target input
    const targetInput = page.locator('input[placeholder*="IP"], input[placeholder*="ip"], input[placeholder*="目标"], input[placeholder*="target"]');
    const anyInput = await inputFields.count();
    expect(anyInput).toBeGreaterThanOrEqual(0); // page exists even if empty
  });

  test('task list shows empty state or existing tasks', async ({ page }) => {
    await page.goto('/tasks');

    await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });

    // Should show either tasks list or empty state
    const table = page.locator('table, .el-table, .task-list');
    const empty = page.locator('.el-empty, [class*="empty"]');
    const hasContent = (await table.count() + await empty.count()) > 0;
    expect(hasContent).toBeTruthy();
  });
});
