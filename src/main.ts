import {
  makePool,
  makeRedis,
  migrate,
  parseRuntimeConfig,
  retryStartupMigration,
} from "./config.js";
import { createApp } from "./app.js";
import { FakeAI, GeminiAI, Scanner, parseTimeoutMs } from "./scanner.js";
import { DemoFetcher, SafeFetcher } from "./fetcher.js";
import { QueueWorker, streams } from "./queue.js";
import { PollBackoff } from "./polling.js";

const config = parseRuntimeConfig();
const parserTimeout = parseTimeoutMs(process.env.PARSE_TIMEOUT_MS);
if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
const key = process.env.RATE_LIMIT_KEY;
if (!key || key.length < 32 || key.startsWith("replace-with-"))
  throw new Error("Set RATE_LIMIT_KEY to at least 32 random characters");
const db = makePool(process.env.DATABASE_URL, config.connectionTimeoutMillis);
const redis = makeRedis(process.env.REDIS_URL ?? "redis://localhost:6379");
redis.on("error", () => {
  /* reconnect without printing credentials */
});
void redis.connect().catch(() => {});
await retryStartupMigration(() => migrate(db));
const { demo, origin, signupEnabled, trustedProxyCidrs } = config;
const ai =
  process.env.GEMINI_API_KEY && !demo
    ? new GeminiAI(
        process.env.GEMINI_API_KEY,
        process.env.GEMINI_MODEL ?? "gemini-3.5-flash-lite",
      )
    : new FakeAI();
const pollers = { scans: new PollBackoff(), clicks: new PollBackoff() };
const { app } = createApp({
  db,
  redis,
  ai,
  origin,
  rateKey: key,
  secure: origin.startsWith("https:"),
  demo,
  fakeAI: ai instanceof FakeAI,
  webDir: "web-dist",
  trustedProxyCidrs,
  signupEnabled,
  wakeScanWorker: () => pollers.scans.wake(),
});
const worker = new QueueWorker(
  db,
  redis,
  new Scanner(
    demo ? new DemoFetcher() : new SafeFetcher(),
    ai,
    undefined,
    undefined,
    parserTimeout,
  ),
);
let running = true;
async function work(kind: "scans" | "clicks") {
  const poller = pollers[kind];
  while (running) {
    let foundWork = false;
    try {
      await worker.init();
      if (kind === "scans") foundWork = (await worker.dispatch()) > 0;
      const consumed = await worker.consume(streams[kind]);
      foundWork = foundWork || consumed > 0;
      if (kind === "clicks" && consumed > 0) {
        poller.reset();
        continue;
      }
      if (kind === "scans")
        await db.query("DELETE FROM sessions WHERE expires_at<=now()");
    } catch {
      /* Redis/DB recover; SQL outbox retains scans */
    }
    if (kind === "scans") {
      try {
        const processed = await worker.processDue();
        foundWork = foundWork || processed;
      } catch {
        /* durable SQL recovery on next poll */
      }
    }
    if (running) await poller.wait(foundWork);
  }
}
void work("scans");
void work("clicks");
const server = app.listen(Number(process.env.PORT ?? 8080), "0.0.0.0", () =>
  console.log("HopSentry listening"),
);
for (const signal of ["SIGINT", "SIGTERM"])
  process.on(signal, () => {
    running = false;
    pollers.scans.wake();
    pollers.clicks.wake();
    server.close(() => {
      redis.disconnect();
      void db.end();
    });
  });
