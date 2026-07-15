import { defineConfig, devices } from '@playwright/test';

export default defineConfig({
  testDir: '.',
  timeout: 60_000,
  expect: { timeout: 10_000 },
  fullyParallel: false,
  forbidOnly: !!process.env.CI,
  retries: process.env.CI ? 1 : 0,
  workers: 1,
  reporter: process.env.CI ? 'github' : 'html',

  use: {
    baseURL: process.env.BASE_URL || 'http://localhost:80',
    trace: 'on-first-retry',
    screenshot: 'only-on-failure',
  },

  projects: [
    // Setup project — stores auth token in localStorage
    {
      name: 'setup',
      testMatch: /auth\.setup\.ts/,
    },
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
      dependencies: ['setup'],
    },
  ],

  webServer: process.env.SKIP_WEBSERVER
    ? undefined
    : [
        {
          command: 'cd ../backend && uvicorn main:app --host 0.0.0.0 --port 8000',
          cwd: '.',
          port: 8000,
          reuseExistingServer: true,
          timeout: 30_000,
        },
        {
          command: 'cd ../frontend && npm run dev',
          cwd: '.',
          port: 3000,
          reuseExistingServer: true,
          timeout: 30_000,
        },
      ],
});
