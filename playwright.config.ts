import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "./tests/playwright",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: [
    ["list"],
    ["junit", { outputFile: "playwright-results/junit.xml" }],
    ["html", { outputFolder: "playwright-results/html", open: "never" }]
  ],
  use: {
    baseURL: process.env.MEIKA_API_BASE_URL,
    extraHTTPHeaders: { "User-Agent": "Meika-Quality-Playwright/1.0" },
    ignoreHTTPSErrors: false
  }
});
