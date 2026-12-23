import { createServer } from "node:http";
import assert from "node:assert/strict";
import { chromium } from "playwright";

const firstHost = "continuation-first.example.invalid";
const secondHost = "continuation-second.example.invalid";
let firstHits = 0,
  secondHits = 0;
const first = createServer((_req, res) => {
  firstHits++;
  res.writeHead(302, { Location: "http://" + secondHost + "/landed" });
  res.end();
});
const second = createServer((_req, res) => {
  secondHits++;
  res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
  res.end("<h1>Cross-origin destination reached</h1>");
});
const listen = (server) =>
  new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
await Promise.all([listen(first), listen(second)]);
const firstPort = first.address().port,
  secondPort = second.address().port;
const browser = await chromium.launch({
  headless: true,
  args: [
    "--no-proxy-server",
    "--host-resolver-rules=MAP " +
      firstHost +
      " 127.0.0.1:" +
      firstPort +
      ", MAP " +
      secondHost +
      " 127.0.0.1:" +
      secondPort,
  ],
});
const origin = "http://localhost:8080";
try {
  const ctx = await browser.newContext();
  const signup = await ctx.request.post(origin + "/api/signup", {
    headers: { Origin: origin },
    data: {
      email: "cross-origin-" + Date.now() + "@example.com",
      password: "browser-cross-origin-password",
    },
  });
  assert.equal(signup.status(), 201);
  const { csrf } = await signup.json();
  const created = await ctx.request.post(origin + "/api/links", {
    headers: { Origin: origin, "X-CSRF-Token": csrf },
    data: {
      destination: "http://" + firstHost + "/",
      code: "browser-cross-origin",
    },
  });
  assert.equal(created.status(), 201);
  const page = await ctx.newPage();
  const violations = [];
  page.on("console", (event) => {
    if (event.text().includes("Content Security Policy"))
      violations.push(event.text());
  });
  await page.goto(origin + "/p/browser-cross-origin");
  // Demo fetcher deliberately cannot inspect this fixture, so the durable
  // worker eventually marks it UNKNOWN. Wait for a stable preview.
  await page
    .getByRole("heading", { name: "Verification inconclusive" })
    .waitFor({ timeout: 45000 });
  await page.getByRole("button", { name: "Continue to destination" }).click();
  try {
    await page
      .getByRole("heading", { name: "Cross-origin destination reached" })
      .waitFor({ timeout: 10000 });
  } catch (error) {
    console.error(
      "R1 Chromium failure: first hits",
      firstHits,
      "second hits",
      secondHits,
      "URL",
      page.url(),
      "CSP",
      violations,
    );
    throw error;
  }
  assert.equal(page.url(), "http://" + secondHost + "/landed");
  assert.ok(
    firstHits >= 1 && secondHits >= 1,
    "both actual HTTP fixture origins must receive requests",
  );
  console.log(
    "PASS R1: Chromium Continue followed an actual HTTP 302 across two distinct origins",
  );
} finally {
  await browser.close();
  await Promise.all([
    new Promise((resolve) => first.close(resolve)),
    new Promise((resolve) => second.close(resolve)),
  ]);
}
