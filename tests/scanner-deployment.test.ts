import test from "node:test";
import assert from "node:assert/strict";
import * as scannerModule from "../src/scanner.js";
import { Scanner, type AI } from "../src/scanner.js";

const neutral =
  "<p>Welcome to our service portal. Browse public information and support pages.</p>";
const cleanAI: AI = {
  analyze: async () => ({
    riskScore: 0,
    summary: "No AI indicators",
    reasons: [],
  }),
  suggest: async () => "test-code",
};
function scan(
  html: string,
  host = "ordinary.example",
  days: number | null = 400,
  parseDeadline = 2000,
) {
  // Reflect.construct lets this exact regression file run against the old
  // four-argument Scanner, which ignored the injected fifth argument.
  const scanner = Reflect.construct(Scanner, [
    {
      fetch: async () => ({
        finalUrl: "https://" + host + "/",
        html,
        simulated: false,
      }),
    },
    cleanAI,
    async () => days,
    200,
    parseDeadline,
  ]) as Scanner;
  return scanner.scan("https://" + host + "/");
}

test("PARSE_TIMEOUT_MS accepts the default and bounded integer overrides", () => {
  const parse = (
    scannerModule as unknown as { parseTimeoutMs: (value?: string) => number }
  ).parseTimeoutMs;
  assert.equal(parse(), 2000);
  assert.equal(parse("1000"), 1000);
  assert.equal(parse("10000"), 10000);
  for (const invalid of ["999", "10001", "", "NaN", "1000.5", "1e3", " 2000 "])
    assert.throws(() => parse(invalid), /PARSE_TIMEOUT_MS/);
});

test("parser deadline alone returns UNKNOWN instead of accusing a neutral page", async () => {
  const result = await scan(neutral, "ordinary.example", 400, 1);
  assert.equal(result.state, "UNKNOWN", JSON.stringify(result));
  assert.equal(result.score, null);
  assert.ok(
    result.reasons.some((r) =>
      /parsing.*deadline|parse.*timed out/i.test(r.detail),
    ),
  );
});

test("parser deadline retains lookalike warning", async () => {
  const result = await scan(neutral, "paypal-login.example", 400, 1);
  assert.equal(result.state, "SUSPICIOUS");
  assert.equal(result.score, 65);
  assert.ok(result.reasons.some((r) => /lookalike/i.test(r.detail)));
  assert.ok(
    result.reasons.some((r) =>
      /parsing.*deadline|parse.*timed out/i.test(r.detail),
    ),
  );
});

test("parser deadline retains RDAP age warning", async () => {
  const result = await scan(neutral, "ordinary.example", 3, 1);
  assert.equal(result.state, "SUSPICIOUS");
  assert.equal(result.score, 60);
  assert.ok(
    result.reasons.some((r) => /registration age.*under/i.test(r.detail)),
  );
  assert.ok(
    result.reasons.some((r) =>
      /parsing.*deadline|parse.*timed out/i.test(r.detail),
    ),
  );
});

test(
  "node-budget failure remains SUSPICIOUS at score 50",
  { timeout: 15000 },
  async () => {
    const result = await scan(
      neutral + "<div></div>".repeat(62000),
      "ordinary.example",
      400,
      10000,
    );
    assert.equal(result.state, "SUSPICIOUS");
    assert.equal(result.score, 50);
    assert.ok(
      result.reasons.some((r) =>
        /parsing failed|resource limits|node budget/i.test(r.detail),
      ),
    );
  },
);

for (const [name, markup] of [
  ["SBI registration heading", "<h2>Register with State Bank of India</h2>"],
  ["SBI registration button", "<button>Register with SBI</button>"],
  ["Netflix button", "<button>Continue with Netflix</button>"],
  ["unrelated OAuth wording in paragraph", "<p>Continue with Google</p>"],
  ["unrelated registration wording in span", "<span>Sign up with Apple</span>"],
] as const) {
  test(
    "non-OAuth impersonation context: " + name + " cannot be SAFE",
    async () => {
      const result = await scan(neutral + markup + '<input type="password">');
      assert.notEqual(result.state, "SAFE", JSON.stringify(result));
    },
  );
}

for (const [name, markup] of [
  ["OAuth link", '<a href="https://google.com/">Sign in with Google</a>'],
  [
    "explicit logo and provider phrase",
    '<button><img alt="Google"> Continue with Google</button>',
  ],
] as const) {
  test("legitimate OAuth control: " + name + " remains SAFE", async () => {
    const result = await scan(neutral + markup + '<input type="password">');
    assert.equal(result.state, "SAFE", JSON.stringify(result));
  });
}

test("legitimate OAuth control: OAuth button inside heading remains UNKNOWN", async () => {
  const result = await scan(neutral + "<h1><button>Continue with Google</button></h1>" + '<input type="password">');
  assert.equal(result.state, "UNKNOWN", JSON.stringify(result));
});

test("ambiguous OAuth button logo alone is UNKNOWN, not a warning", async () => {
  const result = await scan(
    neutral +
      '<button><img alt="Google"> Continue</button><input type="password">',
  );
  assert.equal(result.state, "UNKNOWN", JSON.stringify(result));
  assert.ok((result.score ?? 0) < 50);
  assert.ok(result.reasons.some((r) => /logo|artwork/i.test(r.detail)));
});

for (const [name, title] of [
  ["zero-width inside brand", "Pay\u200bPal login"],
  ["Hangul filler between brand and login", "PayPal\u3164Login"],
] as const) {
  test(name + " still triggers an impersonation warning", async () => {
    const result = await scan(
      neutral + "<h1>" + title + '</h1><input type="password">',
    );
    assert.equal(result.state, "SUSPICIOUS", JSON.stringify(result));
    assert.equal(result.score, 85);
  });
}
