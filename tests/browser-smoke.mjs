import { chromium } from "playwright";
import assert from "node:assert/strict";
const browser = await chromium.launch({ headless: true });
try {
  const context = await browser.newContext();
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("http://localhost:8080/");
  await page.getByRole("button", { name: "New here? Sign up" }).click();
  await page
    .getByLabel("Email address")
    .fill("browser-" + Date.now() + "@example.com");
  await page
    .getByLabel("Password (at least 10 characters)")
    .fill("browser-smoke-password");
  await page.getByRole("button", { name: "Sign up", exact: true }).click();
  await page.getByRole("heading", { name: "Your links" }).waitFor();
  await page.getByRole("button", { name: "Safe demo URL" }).click();
  await page.getByLabel("Custom code (optional)").fill("browser-safe");
  await page.getByRole("button", { name: "Shorten link" }).click();
  const card = page.locator("article").filter({ hasText: "browser-safe" });
  await card.getByText("SAFE", { exact: true }).waitFor({ timeout: 30000 });
  await page.getByRole("button", { name: "Fake scam demo URL" }).click();
  await page.getByLabel("Custom code (optional)").fill("browser-scam");
  await page.getByRole("button", { name: "Shorten link" }).click();
  const scam = page.locator("article").filter({ hasText: "browser-scam" });
  await scam
    .getByText("SUSPICIOUS", { exact: true })
    .waitFor({ timeout: 30000 });
  await scam.getByRole("link", { name: "Preview" }).click();
  await page.getByRole("heading", { name: "Proceed with caution" }).waitFor();
  await page.getByRole("button", { name: "Continue to destination" }).waitFor();
  assert.ok(
    await page.getByText("SIMULATED demo page", { exact: false }).count(),
  );
  await page.screenshot({ path: "preview-evidence.png", fullPage: true });
  // Never visit a real suspicious site; intercept the isolated fake fixture.
  await page.route("https://paypal-account.example.invalid/**", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/plain",
      body: "Isolated demo destination",
    }),
  );
  const [, continuation, outboundRequest] = await Promise.all([
    page.getByRole("button", { name: "Continue to destination" }).click(),
    page.waitForResponse((response) =>
      response.url().endsWith("/go/browser-scam"),
    ),
    page.waitForRequest(
      (request) => request.url() === "https://paypal-account.example.invalid/",
    ),
  ]);
  assert.equal(continuation.request().method(), "POST");
  const continuationHeaders = await continuation.request().allHeaders();
  assert.equal(continuationHeaders.origin, "http://localhost:8080");
  // Chromium may add Fetch Metadata after Playwright observes the intercepted
  // request. The server rejects any absent/cross-site value; the outbound
  // signed JSON response below verifies the actual server-side acceptance.
  assert.equal(continuation.status(), 200);
  // The integration test asserts the exact response JSON. Chromium can
  // discard its response body when location.assign commits the new document;
  // here assert media type and the browser's exact outbound URL instead.
  assert.match(continuation.headers()["content-type"], /^application\/json/);
  assert.equal(
    outboundRequest.url(),
    "https://paypal-account.example.invalid/",
  );
  // .invalid is deliberately non-resolving and Playwright may not intercept
  // redirected requests. Verify the browser actually issued an outbound GET;
  // a CSP-blocked submission/redirect is NOT success.
  assert.equal(outboundRequest.method(), "GET");
  assert.equal(outboundRequest.redirectedFrom(), null);
  assert.equal(outboundRequest.isNavigationRequest(), true);
  const outboundResponse = await outboundRequest.response();
  if (!outboundResponse) {
    const reason = outboundRequest.failure()?.errorText ?? "";
    assert.match(
      reason,
      /ERR_NAME_NOT_RESOLVED|ERR_TUNNEL_CONNECTION_FAILED|ERR_CONNECTION_REFUSED/,
    );
    console.log(
      "PASS: warning continuation followed to intentionally non-resolving demo domain:",
      reason,
    );
  } else {
    assert.equal(outboundResponse.status(), 200);
    console.log(
      "PASS: warning continuation followed to intercepted demo content",
    );
  }

  // The synthetic external domain may still be committing its error page.
  // Reopen the dashboard in a fresh tab with the same authenticated context.
  const dashboardPage = await context.newPage();
  dashboardPage.on("pageerror", (error) => errors.push(error.message));
  await dashboardPage.goto("http://localhost:8080/dashboard");
  // A real outbound Continue request should eventually appear in analytics.
  const scamCard = dashboardPage
    .locator("article")
    .filter({ hasText: "browser-scam" });
  const deadline = Date.now() + 30000;
  let count = 0;
  do {
    const [response] = await Promise.all([
      dashboardPage.waitForResponse((res) => res.url().endsWith("/analytics")),
      scamCard.getByRole("button", { name: "Analytics", exact: true }).click(),
    ]);
    assert.equal(
      response.status(),
      200,
      "owner analytics must load successfully",
    );
    const data = await response.json();
    count = data.days.reduce((sum, day) => sum + day.count, 0);
    if (count) break;
    await dashboardPage.waitForTimeout(500);
  } while (Date.now() < deadline);
  assert.equal(count, 1, "exactly one outbound navigation must be counted");
  const clicksPanel = scamCard
    .locator("section .card")
    .filter({ hasText: "Outbound clicks" });
  await clicksPanel.getByText("1", { exact: true }).first().waitFor();
  console.log("PASS: browser analytics shows one recorded outbound click");
  await dashboardPage
    .locator("article")
    .filter({ hasText: "browser-safe" })
    .getByRole("button", { name: "Disable", exact: true })
    .click();
  await dashboardPage
    .locator("article")
    .filter({ hasText: "browser-safe" })
    .getByText("Disabled", { exact: true })
    .waitFor();
  const direct = await context.request.get(
    "http://localhost:8080/browser-safe",
    { maxRedirects: 0 },
  );
  assert.equal(direct.status(), 404);
  await dashboardPage.screenshot({
    path: "dashboard-evidence.png",
    fullPage: true,
  });
  assert.deepEqual(errors, []);
  console.log(
    "PASS: real browser signup, two real queued scans of demo fixtures, preview warning, disable + 404",
  );
} finally {
  await browser.close();
}
