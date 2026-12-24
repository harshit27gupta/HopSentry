import test from "node:test";
import assert from "node:assert/strict";
import { performance } from "node:perf_hooks";
import { Scanner, FakeAI, type AI } from "../src/scanner.js";

const cleanAI: AI = {
  analyze: async () => ({
    riskScore: 0,
    summary: "No AI indicators",
    reasons: [],
  }),
  suggest: async () => "test-code",
};
const aged = async () => 400;
const inspect = (
  html: string,
  host = "ordinary.example",
  ai: AI = cleanAI,
  simulated = false,
) =>
  new Scanner(
    {
      fetch: async () => ({
        finalUrl: "https://" + host + "/",
        html,
        simulated,
      }),
    },
    ai,
    aged,
    100,
  ).scan("https://" + host + "/");

test(
  "C2: a large flat page must not stall the redirect event loop",
  { timeout: 30000 },
  async () => {
    const html = "<body>" + "<div>abc</div>".repeat(22000) + "</body>";
    const began = performance.now();
    const tick = new Promise<number>((resolve) =>
      setTimeout(() => resolve(performance.now() - began), 10),
    );
    const scanning = inspect(html);
    // Large documents may be rejected, but the event loop must remain available.
    const [elapsed] = await Promise.all([
      tick,
      scanning.catch(() => undefined),
    ]);
    assert.ok(elapsed < 500, "event loop blocked for " + elapsed + " ms");
  },
);

test(
  "C2: deeply nested HTML must not stall the redirect event loop",
  { timeout: 30000 },
  async () => {
    const html =
      "<body>" +
      "<div>".repeat(7500) +
      "content" +
      "</div>".repeat(7500) +
      "</body>";
    const began = performance.now();
    const tick = new Promise<number>((resolve) =>
      setTimeout(() => resolve(performance.now() - began), 10),
    );
    const scanning = inspect(html);
    const [elapsed] = await Promise.all([
      tick,
      scanning.catch(() => undefined),
    ]);
    assert.ok(elapsed < 500, "event loop blocked for " + elapsed + " ms");
  },
);

test("H1: AI failure cannot erase a deterministic phishing verdict", async () => {
  const variants: AI[] = [
    {
      ...cleanAI,
      analyze: async () => ({ riskScore: 101, summary: "safe", reasons: [] }),
    },
    {
      ...cleanAI,
      analyze: async () => {
        throw new Error("provider unavailable");
      },
    },
    { ...cleanAI, analyze: () => new Promise(() => {}) },
  ];
  for (const ai of variants) {
    const result = await inspect(
      '<h1>PayPal account verification</h1><input type="password">',
      "paypal-account.example",
      ai,
    );
    assert.equal(result.state, "SUSPICIOUS");
    assert.ok(result.score! >= 85);
    assert.ok(
      result.reasons.some(
        (r) => r.source === "rule" && /brand/i.test(r.detail),
      ),
    );
    assert.ok(
      result.reasons.some((r) => /AI check unavailable/i.test(r.detail)),
    );
  }
});

test("H4: real pages without a functioning AI are never labelled SAFE", async () => {
  const result = await inspect(
    "<h1>Public documentation</h1><p>Learn how to configure your application with examples and tutorials.</p>",
    "ordinary.example",
    new FakeAI(),
  );
  assert.equal(result.state, "UNKNOWN");
});

test("H4: opaque pages and cross-site redirects are not verified SAFE", async () => {
  const variants = [
    '<div id="root"></div><script>render()</script>',
    '<title>A long informational title that does not reveal the contents of a script-driven page</title><div id="root"></div><script>render()</script>',
    '<meta http-equiv="refresh" content="0;url=https://different.example/"><p>Ordinary public services information and documentation.</p>',
    '<iframe src="https://different.example/"></iframe><p>Public services information and documentation.</p>',
    '<script src="/app.js"></script>',
  ];
  for (const html of variants) {
    const result = await inspect(html);
    assert.notEqual(result.state, "SAFE", html);
  }
});

test("H4: sensitive payment fields and deceptive hosted domains are suspicious", async () => {
  const variants: Array<[string, string]> = [
    [
      "paypal-checkout.example",
      '<h1>Checkout</h1><label>Card number<input></label><label for="cv">CVV</label><input id="cv">',
    ],
    [
      "ordinary.example",
      '<h1>SBI account verification</h1><label for="secret">UPI PIN</label><input id="secret">',
    ],

    [
      "ordinary.example",
      '<h1>Checkout</h1><label>Card number<input autocomplete="cc-number"></label><input name="cvv"><input name="otp">',
    ],
    [
      "ordinary.example",
      '<h1>SBI account verification</h1><input placeholder="UPI PIN">',
    ],
    [
      "paypal.com.account-check.example",
      '<h1>Account log in</h1><input type="password">',
    ],
    [
      "paypal-login.github.io",
      '<h1>Account log in</h1><input type="password">',
    ],
    [
      "ordinary.example",
      "<title>PayPal</title><p>" +
        "a".repeat(12500) +
        '</p><input type="password">',
    ],
    ["ordinary.example", '<img alt="PayPal"><input type="password">'],
    [
      "ordinary.example",
      "<p>" + "a".repeat(12500) + '</p><p>PayPal</p><input type="password">',
    ],
    [
      "ordinary.example",
      '<input placeholder="PayPal username"><input type="password">',
    ],
  ];
  for (const [host, html] of variants) {
    const result = await inspect(html, host);
    assert.ok(
      ["SUSPICIOUS", "BLOCKED"].includes(result.state),
      host + " / " + html.slice(0, 80),
    );
  }
});

test("M1: legitimate mentions, official domains, password fields and ordinary IDNs do not trigger warnings", async () => {
  const variants: Array<[string, string]> = [
    [
      "github.com",
      '<h1>Sign in to GitHub</h1><p>Enter your account details to access your repositories.</p><input type="password">',
    ],
    [
      "recipe.example",
      "<p>This apple pie recipe includes apples, butter, sugar, cinnamon and flour.</p>",
    ],
    [
      "news.example",
      "<p>Google announced a new public event for software developers today.</p>",
    ],
    [
      "amazon.in",
      "<p>Amazon product catalogue and shopping information for customers in India.</p>",
    ],
    [
      "google.co.in",
      "<p>Google search helps users discover information and find websites.</p>",
    ],
    [
      "microsoftonline.com",
      '<p>Microsoft sign in for your work or school account.</p><input type="password">',
    ],
    [
      "उदाहरण.com",
      "<p>सार्वजनिक जानकारी और दस्तावेज उपलब्ध हैं। यह एक सामान्य वेबसाइट है।</p>",
    ],
  ];
  for (const [host, html] of variants) {
    const result = await inspect(html, host);
    assert.ok(
      ["SAFE", "UNKNOWN"].includes(result.state),
      host + " got " + result.state,
    );
    assert.ok((result.score ?? 0) < 50);
  }
});
