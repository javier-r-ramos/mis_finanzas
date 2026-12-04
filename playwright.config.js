const { defineConfig, devices } = require('@playwright/test');
module.exports = defineConfig({
  testDir: './tests',
  timeout: 60000,
  retries: 1,
  reporter: [['list']],
  use: { baseURL: 'http://127.0.0.1:8765', ...devices['iPhone 13'], browserName: 'chromium', launchOptions: { executablePath: process.env.CHROMIUM_PATH || undefined } },
  webServer: { command: 'python3 -m http.server 8765', url: 'http://127.0.0.1:8765/index.html', reuseExistingServer: true },
});
