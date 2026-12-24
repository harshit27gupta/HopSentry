import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import { Pool, type PoolClient } from "pg";
import { Redis } from "ioredis";

const DEFAULT_CONNECTION_TIMEOUT_MS = 10_000;
const MAX_CONNECTION_TIMEOUT_MS = 60_000;

function readBoolean(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: boolean,
): boolean {
  const value = env[name];
  if (value === undefined) return fallback;
  if (value === "true") return true;
  if (value === "false") return false;
  throw new Error(`${name} must be true or false`);
}

function checkedConnectionTimeout(ms: number): number {
  if (!Number.isInteger(ms) || ms < 1 || ms > MAX_CONNECTION_TIMEOUT_MS)
    throw new Error(
      "PG_CONNECTION_TIMEOUT_MS must be an integer from 1 to 60000",
    );
  return ms;
}

function connectionTimeout(env: NodeJS.ProcessEnv): number {
  const raw = env.PG_CONNECTION_TIMEOUT_MS;
  if (raw === undefined) return DEFAULT_CONNECTION_TIMEOUT_MS;
  if (!/^[0-9]+$/.test(raw))
    throw new Error(
      "PG_CONNECTION_TIMEOUT_MS must be an integer from 1 to 60000",
    );
  return checkedConnectionTimeout(Number(raw));
}

function readOrigin(raw: string | undefined, requireHttps: boolean): string {
  if (raw === undefined && !requireHttps) return "http://localhost:8080";
  try {
    const parsed = new URL(raw ?? "");
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      (requireHttps && parsed.protocol !== "https:") ||
      parsed.origin !== raw
    )
      throw new Error("invalid origin");
    return parsed.origin;
  } catch {
    // Never echo the input: a misconfigured URL may contain credentials.
    throw new Error(
      requireHttps
        ? "PUBLIC_ORIGIN must be an explicit HTTPS origin without credentials, path, query, or fragment"
        : "PUBLIC_ORIGIN must be an exact HTTP or HTTPS origin",
    );
  }
}

function readProxyCidrs(raw: string | undefined): string[] {
  if (!raw?.trim()) return [];
  return raw.split(",").map((entry) => {
    const value = entry.trim();
    const [address, prefix, ...rest] = value.split("/");
    const family = address.includes("%") ? 0 : isIP(address);
    const maxPrefix = family === 4 ? 32 : 128;
    if (
      !family ||
      rest.length ||
      (prefix !== undefined &&
        (!/^[1-9][0-9]*$/.test(prefix) || Number(prefix) > maxPrefix))
    )
      throw new Error(
        "TRUST_PROXY_CIDRS must contain only explicit IPs or non-wildcard CIDRs",
      );
    return value;
  });
}

/** Validate deployment settings before opening any network connection. */
export function parseRuntimeConfig(env: NodeJS.ProcessEnv = process.env) {
  const production = env.NODE_ENV === "production";
  const demo = readBoolean(env, "DEMO_MODE", false);
  return {
    production,
    demo,
    origin: readOrigin(env.PUBLIC_ORIGIN, production && !demo),
    signupEnabled: readBoolean(env, "SIGNUP_ENABLED", true),
    connectionTimeoutMillis: connectionTimeout(env),
    trustedProxyCidrs: readProxyCidrs(env.TRUST_PROXY_CIDRS),
  };
}

export function makePool(
  url: string,
  connectionTimeoutMillis = DEFAULT_CONNECTION_TIMEOUT_MS,
): Pool {
  const pool = new Pool({
    connectionString: url,
    connectionTimeoutMillis: checkedConnectionTimeout(connectionTimeoutMillis),
    max: 12,
  });
  // pg evicts idle clients when their underlying connection is lost. The next
  // query acquires a replacement; do not end the entire pool on an idle error.
  pool.on("error", () => {
    console.warn("Idle PostgreSQL connection lost; next query will reconnect");
  });
  return pool;
}
export const makeRedis = (url: string) =>
  new Redis(url, {
    enableOfflineQueue: false,
    maxRetriesPerRequest: 0,
    commandTimeout: 500,
    retryStrategy: (n) => Math.min(n * 100, 2000),
    lazyConnect: true,
  });
export async function migrate(pool: Pool) {
  await pool.query(
    await readFile(new URL("../src/schema.sql", import.meta.url), "utf8"),
  );
}

type StartupRetryOptions = {
  deadlineMs?: number;
  initialDelayMs?: number;
  maxDelayMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  onRetry?: () => void;
};

/** Retry the idempotent schema migration until the database is ready or startup times out. */
export async function retryStartupMigration(
  task: () => Promise<void>,
  options: StartupRetryOptions = {},
): Promise<void> {
  const deadlineMs = options.deadlineMs ?? 60_000;
  const now = options.now ?? (() => performance.now());
  const sleep =
    options.sleep ??
    ((ms) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const onRetry =
    options.onRetry ??
    (() => console.warn("Database startup migration unavailable; retrying"));
  const maxDelay = options.maxDelayMs ?? 5_000;
  let delay = options.initialDelayMs ?? 1_000;
  const end = now() + deadlineMs;
  let expired = false;
  let deadlineTimer: ReturnType<typeof setTimeout> | undefined;
  const migrationError = () =>
    new Error("Database migration unavailable before startup deadline");

  async function run(): Promise<void> {
    while (!expired && now() < end) {
      try {
        await task();
        if (expired || now() >= end) throw migrationError();
        return;
      } catch {
        if (expired || now() >= end) break;
        onRetry();
        const remaining = end - now();
        if (remaining <= 0) break;
        await sleep(Math.min(delay, remaining));
        delay = Math.min(delay * 2, maxDelay);
      }
    }
    throw migrationError();
  }

  const deadline = new Promise<never>((_resolve, reject) => {
    deadlineTimer = setTimeout(() => {
      expired = true;
      reject(migrationError());
    }, deadlineMs);
  });
  try {
    // Also bound a stalled migration; do not retry an operation that is still
    // in flight. Startup fails instead of serving a partially initialized app.
    await Promise.race([run(), deadline]);
  } finally {
    clearTimeout(deadlineTimer);
  }
}
export async function transaction<T>(
  pool: Pool,
  fn: (db: PoolClient) => Promise<T>,
): Promise<T> {
  const db = await pool.connect();
  // The pool installs its own error listener only on idle clients. Keep an
  // error listener throughout checkout so disconnects between queries cannot
  // crash the process. A broken client must never return to the idle pool.
  let broken: Error | undefined;
  const onDisconnect = (error: Error) => {
    broken ??= error;
  };
  db.on("error", onDisconnect);
  try {
    await db.query("BEGIN");
    const result = await fn(db);
    if (broken) throw broken;
    await db.query("COMMIT");
    if (broken) throw broken;
    return result;
  } catch (err) {
    try {
      await db.query("ROLLBACK");
    } catch (rollbackError) {
      // Log neither the operation nor rollback error here: they could include
      // database details. Keep the original failure for the caller and discard
      // the connection because its transactional state is no longer reliable.
      broken ??=
        rollbackError instanceof Error
          ? rollbackError
          : new Error("Transaction rollback failed");
    }
    throw err;
  } finally {
    db.removeListener("error", onDisconnect);
    db.release(broken);
  }
}
export function bounded<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("deadline exceeded")), ms);
    promise.then(
      (value) => {
        clearTimeout(timer);
        resolve(value);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      },
    );
  });
}
