import { test as setup, expect } from '@playwright/test';

const authFile = 'playwright/.auth/user.json';

setup('authenticate', async ({ page }) => {
  // Navigate to the app — token auto-fill from MainLayout sidebar
  await page.goto('/');

  // Set auth token in localStorage (simulates the MainLayout auto-fill)
  await page.evaluate(() => {
    localStorage.setItem('pentest_token', 'sk-test-token');
  });

  // Reload to pick up the token
  await page.reload();

  // Verify we're on the main page (WarRoom) without auth error
  await expect(page.locator('.el-main')).toBeVisible({ timeout: 10_000 });

  // Save auth state
  await page.context().storageState({ path: authFile });
});
