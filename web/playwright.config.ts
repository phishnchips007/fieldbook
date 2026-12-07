import { defineConfig, devices } from '@playwright/test'

// Tests the replay build (`npm run build:replay`) at the path GitHub Pages would serve it from.
export default defineConfig({
  testDir: 'e2e',
  forbidOnly: !!process.env.CI,
  reporter: process.env.CI ? 'github' : 'list',
  use: { baseURL: 'http://localhost:4175/fieldbook/' },
  projects: [
    { name: 'desktop', use: { ...devices['Desktop Chrome'] } },
    { name: 'phone', use: { ...devices['Pixel 7'] } },
  ],
  webServer: { command: 'npm run preview:replay', url: 'http://localhost:4175/fieldbook/', reuseExistingServer: !process.env.CI },
})
