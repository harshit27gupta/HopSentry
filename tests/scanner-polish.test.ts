import test from "node:test";
import assert from "node:assert/strict";
import { Scanner, type AI } from "../src/scanner.js";

const neutral =
  "<p>Welcome to the service portal. Browse the public information and support pages.</p>";
const cleanAI: AI = {
  analyze: async () => ({
    riskScore: 0,
    summary: "No AI indicators",
    reasons: [],
  }),
  suggest: async () => "test-code",
};
const scan = (html: string, host = "ordinary.example", ai: AI = cleanAI) =>
  new Scanner(
    {
      fetch: async () => ({
        finalUrl: "https://" + host + "/",
        html,
        simulated: false,
      }),
    },
    ai,
    async () => 400,
    200,
  ).scan("https://" + host + "/");

test("adjacent OAuth buttons retain their word boundary in extracted text", async () => {
  let extracted = "";
  const ai: AI = {
    ...cleanAI,
    analyze: async (input) => {
      extracted = input.text;
      return cleanAI.analyze(input);
    },
  };
  const result = await scan(
    neutral +
      '<h1>Account login</h1><input type="password"><button>Continue with Google</button><button>Continue with Apple</button>',
    "ordinary.example",
    ai,
  );
  assert.match(extracted, /Continue with Google Continue with Apple/);
  assert.equal(result.state, "SAFE");
});

for (const phrase of ["Sign up with Google", "Register with Apple"]) {
  test("OAuth button " + phrase + " does not imply impersonation", async () => {
    const result = await scan(
      neutral +
        '<h1>Account login</h1><input type="password"><button>' +
        phrase +
        "</button>",
    );
    assert.equal(result.state, "SAFE", JSON.stringify(result));
  });
}

test("OAuth sign-in logo inside button is not a page identity", async () => {
  const result = await scan(
    neutral +
      '<h1>Account login</h1><input type="password"><button><img alt="Google"> Continue</button><button><img alt="Apple"> Sign in</button>',
  );
  assert.equal(result.state, "UNKNOWN", JSON.stringify(result));
});

test("brand logo outside the sign-in button remains a page identity", async () => {
  const result = await scan(
    neutral +
      '<img alt="PayPal"><input type="password"><button><img alt="Google"> Continue</button>',
  );
  assert.ok(
    ["SUSPICIOUS", "BLOCKED"].includes(result.state),
    JSON.stringify(result),
  );
  assert.ok(
    result.reasons.some((r) => /brand identity label.*paypal/i.test(r.detail)),
  );
});

test("brand logo in a non-authentication button remains a page identity", async () => {
  const result = await scan(
    neutral + '<input type="password"><button><img alt="PayPal">Pay</button>',
  );
  assert.ok(
    ["SUSPICIOUS", "BLOCKED"].includes(result.state),
    JSON.stringify(result),
  );
});

for (const [host, brand] of [
  ["amazon.es", "Amazon"],
  ["amazon.co.jp", "Amazon"],
  ["google.es", "Google"],
  ["google.com.br", "Google"],
  ["apple.co", "Apple"],
  ["microsoft.net", "Microsoft"],
] as const) {
  test(
    "verified official domain " + host + " is not a brand lookalike",
    async () => {
      const result = await scan(
        neutral + "<h1>" + brand + ' account login</h1><input type="password">',
        host,
      );
      assert.equal(result.state, "SAFE", JSON.stringify(result));
    },
  );
}

for (const host of [
  "pineapple.co",
  "applebees.com",
  "crosbie.com",
  "googleblog.com",
  "googleapis.com",
  "googleusercontent.com",
  "amazonaws.com",
  "amazonpay.in",
]) {
  test(
    "ordinary domain " + host + " is not flagged merely for brand substring",
    async () => {
      const result = await scan(neutral, host);
      assert.ok(
        !["SUSPICIOUS", "BLOCKED"].includes(result.state),
        JSON.stringify(result),
      );
    },
  );
}

for (const host of [
  "paypal-account.example",
  "paypa1.com",
  "gooogle.com",
  "amaz0n.in",
  "sbi-kyc.com",
  "paypal.github.io",
  "g00gle.com",
  "securepaypal.com",
  "paypallogin.com",
  "paypalsignin.com",
  "paypalverify.com",
  "paypalaccount.com",
  "paypalsupport.com",
  "paypalkyc.com",
  "paypalupdate.com",
]) {
  test("brand lookalike " + host + " retains suspicious verdict", async () => {
    const result = await scan(neutral, host);
    assert.ok(
      ["SUSPICIOUS", "BLOCKED"].includes(result.state),
      JSON.stringify(result),
    );
    assert.ok(result.reasons.some((r) => /lookalike/i.test(r.detail)));
  });
}

for (const [name, brand] of [
  ["plain", "PayPal"],
  ["split-tag", "<span>Pay</span><span>Pal</span>"],
  ["Cyrillic", "РауРаl"],
  ["zero-width", "Pay\u200bPal"],
  ["soft-hyphen", "Pay\u00adPal"],
] as const) {
  test(name + " PayPal password form is never SAFE", async () => {
    const result = await scan(
      neutral +
        "<h1>" +
        brand +
        ' account verification</h1><input type="password">',
    );
    assert.notEqual(result.state, "SAFE", JSON.stringify(result));
    assert.ok(
      ["SUSPICIOUS", "BLOCKED"].includes(result.state),
      JSON.stringify(result),
    );
  });
}
