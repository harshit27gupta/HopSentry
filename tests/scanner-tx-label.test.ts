import test from "node:test";
import assert from "node:assert/strict";
import { Scanner, type AI } from "../src/scanner.js";

const cleanAI: AI = {
  analyze: async () => ({ riskScore: 0, summary: "No AI indicators", reasons: [] }),
  suggest: async () => "test-code",
};
const neutral = "<p>Welcome to our independent service portal. Browse public information and support pages.</p>";
async function scan(markup: string) {
  const url = "https://ordinary.example/";
  return new Scanner(
    { fetch: async () => ({ finalUrl: url, html: neutral + markup + '<input type="password">', simulated: false }) },
    cleanAI, async () => 400, 200, 10000,
  ).scan(url);
}

for (const [name, markup] of [
  ["separate continue label", "<p>Or continue with</p><button>Google</button>"],
  ["separate continue label and two providers", "<p>Or continue with</p><button>Google</button><button>Apple</button>"],
  ["separate sign-in label and link", "<p>Sign in with</p><a href='/g'>Google</a>"],
  ...["PayPal", "Google", "Microsoft", "Apple", "Amazon"].map((brand) => [
    "bare provider button " + brand, "<button>" + brand + "</button>",
  ]),
  ["heading containing only OAuth link", "<h1><a href='#'>Sign in with PayPal</a></h1>"],
  ["heading containing only OAuth button", "<h1><button>Sign in with PayPal</button></h1>"],
  ["heading containing only bare provider button", "<h1><button>Google</button></h1>"],
] as const) {
  test(name + " is UNKNOWN without a phishing warning", async () => {
    const result = await scan(markup);
    assert.equal(result.state, "UNKNOWN", JSON.stringify(result));
    assert.ok((result.score ?? 0) < 50, JSON.stringify(result));
  });
}

for (const [name, markup] of [
  ["outside plain brand", "<p>Google</p><button>Google</button>"],
  ["outside logo", "<img alt='Google'><button>Google</button>"],
  ["payment button", "<button><img alt='PayPal'>Pay</button>"],
  ["title names brand", "<title>PayPal</title><button>PayPal</button>"],
  ["h1 names brand", "<h1>PayPal</h1><button>PayPal</button>"],
  ["heading with both identity and sign-in link", "<h1>PayPal <a href='#'>Sign in with PayPal</a></h1>"],
] as const) {
  test(name + " retains its warning", async () => {
    const result = await scan(markup);
    assert.equal(result.state, "SUSPICIOUS", JSON.stringify(result));
  });
}
