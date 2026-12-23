import { makePool, makeRedis, migrate } from "./config.js";
import { createApp } from "./app.js";
import { FakeAI, GeminiAI, Scanner } from "./scanner.js";
import { DemoFetcher, SafeFetcher } from "./fetcher.js";
import { QueueWorker, streams } from "./queue.js";

if (!process.env.DATABASE_URL) throw new Error("DATABASE_URL is required");
const db = makePool(process.env.DATABASE_URL);
const redis = makeRedis(process.env.REDIS_URL ?? "redis://localhost:6379");
redis.on("error", () => {
  /* reconnect without printing credentials */
});
void redis.connect().catch(() => {});
await migrate(db);
const demo = process.env.DEMO_MODE === "true";
const ai =
  process.env.GEMINI_API_KEY && !demo
    ? new GeminiAI(
        process.env.GEMINI_API_KEY,
        process.env.GEMINI_MODEL ?? "gemini-3.5-flash-lite",
      )
    : new FakeAI();
const origin = process.env.PUBLIC_ORIGIN ?? "http://localhost:8080";
const key = process.env.RATE_LIMIT_KEY;
if (!key || key.length < 32 || key.startsWith("replace-with-"))
  throw new Error("Set RATE_LIMIT_KEY to at least 32 random characters");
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
  trustedProxyCidrs: (process.env.TRUST_PROXY_CIDRS ?? "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean),
});
const worker = new QueueWorker(
  db,
  redis,
  new Scanner(demo ? new DemoFetcher() : new SafeFetcher(), ai),
);
let running = true;
async function work(kind: "scans" | "clicks") {
  while (running) {
    try {
      await worker.init();
      if (kind === "scans") await worker.dispatch();
      const consumed = await worker.consume(streams[kind]);
      if (kind === "clicks" && consumed > 0) continue;
      if (kind === "scans")
        await db.query("DELETE FROM sessions WHERE expires_at<=now()");
    } catch {
      /* Redis/DB recover; SQL outbox retains scans */
    }
    if (kind === "scans") {
      try {
        await worker.processDue();
      } catch {
        /* durable SQL recovery on next poll */
      }
    }
    await new Promise((r) => setTimeout(r, 500));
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
    server.close(() => {
      redis.disconnect();
      void db.end();
    });
  });
