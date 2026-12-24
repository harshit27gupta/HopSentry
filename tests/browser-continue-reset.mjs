import { createServer } from "node:http";
import assert from "node:assert/strict";
import { chromium } from "playwright";

const host = "continuation-reset.example.invalid";
const origin = "http://localhost:8080";
const hits = { "/empty": 0, "/download": 0 };
const destination = createServer((req, res) => {
  if (req.url === "/empty") {
    hits["/empty"]++;
    res.writeHead(204);
    res.end();
  } else if (req.url === "/download") {
    hits["/download"]++;
    res.writeHead(200, {
      "Content-Type": "application/octet-stream",
      "Content-Disposition": 'attachment; filename="fixture.txt"',
    });
    res.end("Harmless download fixture");
  } else {
    res.writeHead(404);
    res.end();
  }
});
await new Promise((resolve) => destination.listen(0, "127.0.0.1", resolve));
const browser = await chromium.launch({
  headless: true,
  args: [
    "--no-proxy-server",
    "--host-resolver-rules=MAP " + host + " 127.0.0.1:" + destination.address().port,
  ],
});
const failures = [];
try {
  const context = await browser.newContext({ acceptDownloads: true });
  const signup = await context.request.post(origin + "/api/signup", {
    headers: { Origin: origin },
    data: {
      email: "continue-reset-" + Date.now() + "@example.com",
      password: "browser-continue-reset-password",
    },
  });
  assert.equal(signup.status(), 201);
  const { csrf } = await signup.json();
  for (const path of ["/empty", "/download"]) {
    const code = "continue-reset-" + path.slice(1);
    const target = "http://" + host + path;
    const created = await context.request.post(origin + "/api/links", {
      headers: { Origin: origin, "X-CSRF-Token": csrf },
      data: { destination: target, code },
    });
    assert.equal(created.status(), 201);
    const page = await context.newPage();
    try {
      await page.goto(origin + "/p/" + code);
      await page.getByRole("heading", { name: "Verification inconclusive" })
        .waitFor({ timeout: 45000 });
      const button = page.locator("form button[type=submit]");
      await button.waitFor();
      let posts = 0;
      page.on("request", (request) => {
        if (request.url() === origin + "/go/" + code && request.method() === "POST")
          posts++;
      });
      const accepted = page.waitForResponse((response) =>
        response.url() === origin + "/go/" + code && response.request().method() === "POST");
      const outcome = path === "/empty"
        ? page.waitForResponse((response) => response.url() === target)
        : page.waitForEvent("download");
      // Two actual clicks in one browser double-click gesture.
      await button.dblclick({ noWaitAfter: true });
      assert.equal((await accepted).status(), 200);
      const result = await outcome;
      if (path === "/empty") assert.equal(result.status(), 204);
      else {
        assert.equal(result.suggestedFilename(), "fixture.txt");
        assert.equal(await result.failure(), null);
      }
      assert.equal(hits[path], 1);
      assert.equal(page.url(), origin + "/p/" + code);
      assert.equal(posts, 1, "double-click must submit only one continuation");
      assert.equal(await button.isDisabled(), true, "continuation is initially locked");
      try {
        await page.getByRole("button", { name: "Continue to destination" })
          .waitFor({ timeout: 7500 });
        assert.equal(await button.isEnabled(), true);
      } catch (error) {
        throw new Error("Continue did not reset after " + path + ": " + error.message);
      }
      assert.equal(posts, 1);
      console.log("PASS: " + path + " left preview open, exactly one POST and button reset");
    } catch (error) {
      failures.push(path + ": " + error.message);
      console.error("FAIL: " + path + ": " + error.message);
    } finally {
      await page.close();
    }
  }
  assert.deepEqual(failures, []);
} finally {
  await browser.close();
  await new Promise((resolve) => destination.close(resolve));
}
