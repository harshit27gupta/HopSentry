import test from "node:test";
import assert from "node:assert/strict";
import { Scanner, type AI } from "../src/scanner.js";

const cleanAI: AI = {
  analyze: async () => ({
    riskScore: 0,
    summary: "No AI indicators",
    reasons: [],
  }),
  suggest: async () => "test-code",
};
const neutral =
  "<p>Welcome to this public information and service portal. Browse our help and support pages.</p>";
const scan = (
  html: string,
  host = "ordinary.example",
  age: number | null = 400,
) =>
  new Scanner(
    {
      fetch: async () => ({
        finalUrl: "https://" + host + "/",
        html,
        simulated: false,
      }),
    },
    cleanAI,
    async () => age,
    200,
  ).scan("https://" + host + "/");

const opaqueCases = [
  [
    "script-only redirect",
    '<script>window.location.href = "https://other.example/";</script>',
  ],
  ["same-site iframe", '<iframe src="/form"></iframe>'],
  ["object", '<object data="https://other.example/form"></object>'],
  ["embed", '<embed src="https://other.example/form">'],
  ["frame", '<frame src="https://other.example/form">'],
  ["plain div labels", "<div>Card number</div><input><div>CVV</div><input>"],
  ["unbranded UPI PIN", '<input placeholder="UPI PIN">'],
  [
    "contenteditable payment box",
    '<div>Card number</div><div contenteditable="true"></div>',
  ],
] as const;
for (const [name, html] of opaqueCases) {
  test("H4: " + name + " is not verified SAFE", async () => {
    const result = await scan(neutral + html);
    assert.notEqual(result.state, "SAFE", JSON.stringify(result));
  });
}

const impersonationCases = [
  [
    "declarative shadow DOM",
    '<template shadowrootmode="open"><h1>PayPal account verification</h1><input type="password"></template>',
  ],
  [
    "SVG foreignObject",
    '<svg xmlns="http://www.w3.org/2000/svg"><foreignObject><div xmlns="http://www.w3.org/1999/xhtml"><h1>PayPal account verification</h1><input type="password"></div></foreignObject></svg>',
  ],
  [
    "full bank name",
    '<h1>State Bank of India account verification</h1><input type="password">',
  ],
  [
    "Cyrillic brand",
    '<h1>РауРаl account verification</h1><input type="password">',
  ],
  [
    "brand split by tags",
    '<h1><span>Pay</span><span>Pal</span> account verification</h1><input type="password">',
  ],
] as const;
for (const [name, html] of impersonationCases) {
  test("R3/H4: " + name + " impersonation is suspicious", async () => {
    const result = await scan(neutral + html);
    assert.ok(
      ["SUSPICIOUS", "BLOCKED"].includes(result.state),
      JSON.stringify(result),
    );
  });
}

test("H4: scripted page with insufficient visible text is unverified", async () => {
  const result = await scan(
    '<title>An informative title that conceals a script-only page</title><div id="root"></div><script>render()</script>',
  );
  assert.notEqual(result.state, "SAFE");
});

test(
  "H1: oversized parser output retains domain and age warnings",
  { timeout: 15000 },
  async () => {
    const result = await scan(
      neutral + "<div></div>".repeat(62000),
      "paypal-login.example",
      3,
    );
    assert.ok(
      ["SUSPICIOUS", "BLOCKED"].includes(result.state),
      JSON.stringify(result),
    );
    assert.ok(result.reasons.some((r) => /lookalike/i.test(r.detail)));
    assert.ok(
      result.reasons.some((r) => /registration age.*under/i.test(r.detail)),
    );
    assert.ok(
      result.reasons.some((r) => /parsing|budget|limit/i.test(r.detail)),
    );
  },
);

test("H1: fetch errors retain original domain and age warnings", async () => {
  const scanner = new Scanner(
    {
      fetch: async () => {
        throw new Error("fetch timeout");
      },
    },
    cleanAI,
    async () => 3,
    200,
  );
  const result = await scanner.scan("https://paypal-login.example/");
  assert.ok(
    ["SUSPICIOUS", "BLOCKED"].includes(result.state),
    JSON.stringify(result),
  );
  assert.ok(result.reasons.some((r) => /lookalike/i.test(r.detail)));
  assert.ok(
    result.reasons.some((r) => /registration age.*under/i.test(r.detail)),
  );
  assert.ok(result.reasons.some((r) => /fetch/i.test(r.detail)));
});

const honestSites = [
  [
    "Google OAuth",
    "shop.example",
    '<h1>Shop login</h1><input type="password"><button>Continue with Google</button>',
  ],
  [
    "Apple OAuth",
    "shop.example",
    '<h1>Shop login</h1><input type="password"><button>Sign in with Apple</button>',
  ],
  [
    "ordinary merchant mentions Apple",
    "shop.example",
    '<h1>Shop login</h1><input type="password"><p>See our collection of Apple phones.</p>',
  ],
  [
    "normal checkout",
    "shop.example",
    '<h1>Checkout</h1><label>Card number<input name="card-number"></label><label>CVV<input name="cvv"></label>',
  ],
  [
    "normal bank login",
    "bank.example",
    '<h1>Sign in to your bank account</h1><input type="password"><label>OTP<input autocomplete="one-time-code"></label>',
  ],
  ...[
    "amazon.fr",
    "google.fr",
    "google.co.jp",
    "googleblog.com",
    "sbicard.com",
    "pineapple.co",
    "crosbie.com",
    "applebees.com",
  ].map((host) => [host, host, neutral]),
] as const;
for (const [name, host, html] of honestSites) {
  test("M1: " + name + " does not get a suspicious warning", async () => {
    const result = await scan(neutral + html, host);
    assert.ok(
      !["SUSPICIOUS", "BLOCKED"].includes(result.state),
      JSON.stringify(result),
    );
    assert.ok((result.score ?? 0) < 50);
    if (name === "normal checkout") assert.equal(result.state, "UNKNOWN");
  });
}

const unverifiedBrandForms = [
  ["secondary heading", "<h2>PayPal account login</h2>"],
  ["login prompt", "<p>Log in to your PayPal account</p>"],
  ["logo alt text", '<img alt="PayPal logo">'],
  ["OAuth phrase as primary heading", "<h1>Continue with PayPal</h1>"],
] as const;
for (const [name, html] of unverifiedBrandForms) {
  test("Brand-form regression: " + name + " is not verified SAFE", async () => {
    const result = await scan(neutral + html + '<input type="password">');
    assert.notEqual(result.state, "SAFE", JSON.stringify(result));
  });
}
