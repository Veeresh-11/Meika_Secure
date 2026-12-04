import { test, expect } from "@playwright/test";

test("health endpoint returns a healthy service response", async ({ request }) => {
  const response = await request.get("/health");
  expect(response.status()).toBe(200);
  expect(await response.json()).toEqual({ status: "ok" });
  expect(response.headers()["x-content-type-options"]).toBe("nosniff");
  expect(response.headers()["x-frame-options"]).toBe("DENY");
});

test("root endpoint confirms the service is running", async ({ request }) => {
  const response = await request.get("/");
  expect(response.status()).toBe(200);
  expect(await response.json()).toEqual({ status: "running" });
});

test("OpenAPI document is served and identifies Meika Secure ID", async ({ request }) => {
  const response = await request.get("/openapi.json");
  expect(response.status()).toBe(200);
  const schema = await response.json();
  expect(schema.info.title).toBe("Meika Secure ID");
  expect(schema.paths).toBeTruthy();
  expect(Object.keys(schema.paths).length).toBeGreaterThan(0);
});
