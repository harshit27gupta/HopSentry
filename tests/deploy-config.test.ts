import { test } from "node:test";
import assert from "node:assert/strict";
import type { Pool, PoolClient } from "pg";
import * as config from "../src/config.js";

type Settings = {
  production: boolean;
  demo: boolean;
  origin: string;
  signupEnabled: boolean;
  connectionTimeoutMillis: number;
  trustedProxyCidrs: string[];
};
type RetryOptions = {
  deadlineMs?: number;
  initialDelayMs?: number;
  maxDelayMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  onRetry?: () => void;
};
// These contract tests intentionally compile before the new config exports exist.
const { parseRuntimeConfig, makePool, retryStartupMigration } =
  config as unknown as {
    parseRuntimeConfig(env?: NodeJS.ProcessEnv): Settings;
    makePool(url: string, connectionTimeoutMillis?: number): Pool;
    retryStartupMigration(
      task: () => Promise<void>,
      options?: RetryOptions,
    ): Promise<void>;
  };

test("local demo remains compatible with the production Docker image", () => {
  assert.deepEqual(
    parseRuntimeConfig({ NODE_ENV: "production", DEMO_MODE: "true" }),
    {
      production: true,
      demo: true,
      origin: "http://localhost:8080",
      signupEnabled: true,
      connectionTimeoutMillis: 10000,
      trustedProxyCidrs: [],
    },
  );
});

test("real production requires an explicit canonical HTTPS origin", () => {
  const prod = { NODE_ENV: "production", DEMO_MODE: "false" };
  for (const origin of [
    undefined,
    "http://example.com",
    "https://user:pass@example.com",
    "https://example.com/",
    "https://example.com/path",
    "https://example.com?x=1",
    "https://example.com#fragment",
    "https://example.com:443",
    " https://example.com",
    "https://example.com:",
    "not a URL",
  ]) {
    assert.throws(
      () => parseRuntimeConfig({ ...prod, PUBLIC_ORIGIN: origin }),
      /PUBLIC_ORIGIN/,
      String(origin),
    );
  }
  assert.equal(
    parseRuntimeConfig({ ...prod, PUBLIC_ORIGIN: "https://example.com:8443" })
      .origin,
    "https://example.com:8443",
  );
  assert.throws(
    () => parseRuntimeConfig({ NODE_ENV: "production" }),
    /PUBLIC_ORIGIN/,
  );
});

test("SIGNUP_ENABLED and DEMO_MODE accept only literal booleans, signup defaults on", () => {
  assert.equal(parseRuntimeConfig({}).signupEnabled, true);
  assert.equal(
    parseRuntimeConfig({ SIGNUP_ENABLED: "false" }).signupEnabled,
    false,
  );
  assert.equal(
    parseRuntimeConfig({ SIGNUP_ENABLED: "true" }).signupEnabled,
    true,
  );
  for (const bad of ["", "1", "FALSE", " false ", "yes"]) {
    assert.throws(
      () => parseRuntimeConfig({ SIGNUP_ENABLED: bad }),
      /SIGNUP_ENABLED/,
    );
    assert.throws(() => parseRuntimeConfig({ DEMO_MODE: bad }), /DEMO_MODE/);
  }
});

test("pool defaults to 10 seconds and obeys a validated timeout override", async () => {
  assert.equal(parseRuntimeConfig({}).connectionTimeoutMillis, 10000);
  assert.equal(
    parseRuntimeConfig({ PG_CONNECTION_TIMEOUT_MS: "15000" })
      .connectionTimeoutMillis,
    15000,
  );
  for (const bad of ["0", "-1", "", "1.5", "NaN", "1e4", " 1000 ", "60001"]) {
    assert.throws(
      () => parseRuntimeConfig({ PG_CONNECTION_TIMEOUT_MS: bad }),
      /PG_CONNECTION_TIMEOUT_MS/,
    );
  }
  const url = "postgres://test:synthetic-password@localhost/test";
  const defaults = makePool(url);
  const custom = makePool(url, 15000);
  try {
    assert.equal(defaults.options.connectionTimeoutMillis, 10000);
    assert.equal(custom.options.connectionTimeoutMillis, 15000);
  } finally {
    await Promise.all([defaults.end(), custom.end()]);
  }
});

test("idle pool error handler is attached and logs no credentials or error details", async (t) => {
  const warn = t.mock.method(console, "warn", () => {});
  const pool = makePool("postgres://test:synthetic-password@localhost/test");
  try {
    assert.ok(pool.listenerCount("error") > 0);
    pool.emit(
      "error",
      new Error("synthetic-password connection URI"),
      {} as PoolClient,
    );
    const messages = warn.mock.calls
      .flatMap((call) => call.arguments)
      .join(" ");
    assert.ok(messages.length > 0);
    assert.doesNotMatch(messages, /synthetic-password|connection URI/);
  } finally {
    await pool.end();
  }
});

test("startup migration retries transient failures on exponential backoff", async () => {
  let attempts = 0;
  let now = 0;
  const delays: number[] = [];
  let warnings = 0;
  await retryStartupMigration(
    async () => {
      if (++attempts <= 2) throw new Error("transient connection failure");
    },
    {
      deadlineMs: 60000,
      initialDelayMs: 1000,
      maxDelayMs: 5000,
      now: () => now,
      sleep: async (delay) => {
        delays.push(delay);
        now += delay;
      },
      onRetry: () => {
        warnings++;
      },
    },
  );
  assert.equal(attempts, 3);
  assert.equal(warnings, 2);
  assert.deepEqual(delays, [1000, 2000]);
});

test("startup migration stops at its budget and rejects without exposing credentials", async () => {
  let attempts = 0;
  let now = 0;
  const delays: number[] = [];
  await assert.rejects(
    retryStartupMigration(
      async () => {
        attempts++;
        throw new Error("synthetic-password secret URI");
      },
      {
        deadlineMs: 25,
        initialDelayMs: 10,
        maxDelayMs: 20,
        now: () => now,
        sleep: async (delay) => {
          delays.push(delay);
          now += delay;
        },
        onRetry: () => {},
      },
    ),
    (err: unknown) =>
      err instanceof Error &&
      /migration.*(deadline|unavailable)/i.test(err.message) &&
      !/synthetic-password|secret URI/.test(err.message),
  );
  assert.equal(attempts, 2);
  assert.deepEqual(delays, [10, 15]);
});

test("trusted proxy configuration accepts only explicit IPs and non-wildcard CIDRs", () => {
  assert.deepEqual(
    parseRuntimeConfig({ TRUST_PROXY_CIDRS: "" }).trustedProxyCidrs,
    [],
  );
  assert.deepEqual(
    parseRuntimeConfig({
      TRUST_PROXY_CIDRS: "192.0.2.10, 203.0.113.0/24, ::1, 2001:db8::/32",
    }).trustedProxyCidrs,
    ["192.0.2.10", "203.0.113.0/24", "::1", "2001:db8::/32"],
  );
  for (const bad of [
    "true",
    "loopback",
    "uniquelocal",
    "*",
    "0.0.0.0/0",
    "::/0",
    "192.0.2.1/33",
    "2001:db8::/129",
    "192.0.2.999",
    "127.0.0.1,,::1",
    "example.com",
  ]) {
    assert.throws(
      () => parseRuntimeConfig({ TRUST_PROXY_CIDRS: bad }),
      /TRUST_PROXY_CIDRS/,
    );
  }
});
