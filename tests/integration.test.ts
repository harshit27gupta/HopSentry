import { before, after, beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  PostgreSqlContainer,
  type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { GenericContainer, type StartedTestContainer } from "testcontainers";
import supertest from "supertest";
import { makePool, makeRedis, migrate } from "../src/config.js";
import { createApp } from "../src/app.js";
import { Scanner, FakeAI, type AI } from "../src/scanner.js";
import { DemoFetcher, type PageFetcher } from "../src/fetcher.js";
import { QueueWorker, streams, saveClick } from "../src/queue.js";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
let pg: StartedPostgreSqlContainer,
  rd: StartedTestContainer,
  db: Pool,
  redis: Redis;
const origin = "http://localhost:8080";
const fake = new FakeAI();
const fetcher = new DemoFetcher();
const deps = () => ({
  db,
  redis,
  ai: fake,
  origin,
  rateKey: "test-key-32-characters-long-12345",
  secure: false,
  demo: true,
  fakeAI: true,
});
const headers = (csrf?: string) => ({
  Origin: origin,
  ...(csrf ? { "X-CSRF-Token": csrf } : {}),
});
let emailId = 0;
async function signup(app: ReturnType<typeof createApp>["app"]) {
  const agent = supertest.agent(app);
  const email = "tester" + ++emailId + "@example.com";
  const response = await agent
    .post("/api/signup")
    .set(headers())
    .send({ email, password: "strong-password-123" })
    .expect(201);
  assert.match(response.headers["set-cookie"][0], /HttpOnly/i);
  return { agent, csrf: response.body.csrf as string, email };
}
async function newLink(app: ReturnType<typeof createApp>, code?: string) {
  const u = await signup(app.app);
  const r = await u.agent
    .post("/api/links")
    .set(headers(u.csrf))
    .send({ destination: "https://example.com/", ...(code ? { code } : {}) })
    .expect(201);
  return { ...u, link: r.body };
}
before(
  async () => {
    pg = await new PostgreSqlContainer("postgres:16.11-alpine").start();
    rd = await new GenericContainer("redis:7.4.7-alpine")
      .withExposedPorts(6379)
      .start();
    db = makePool(pg.getConnectionUri());
    redis = makeRedis("redis://" + rd.getHost() + ":" + rd.getMappedPort(6379));
    redis.on("error", () => {});
    await redis.connect();
    await migrate(db);
  },
  { timeout: 180000 },
);
beforeEach(async () => {
  await db.query("TRUNCATE users CASCADE");
  await redis.flushdb();
});
after(async () => {
  redis?.disconnect();
  await db?.end();
  await rd?.stop();
  await pg?.stop();
});

test("all five states, no-store redirects, blocked cannot continue, disabled/delete return 404", async () => {
  const ctx = createApp(deps());
  const { agent, csrf, link } = await newLink(ctx, "testlink");
  for (const state of ["SAFE", "PENDING", "UNKNOWN", "SUSPICIOUS", "BLOCKED"]) {
    await db.query(
      "UPDATE links SET state=$1,revision=revision+1 WHERE id=$2",
      [state, link.id],
    );
    const result = await agent.get("/testlink").expect(302);
    assert.equal(result.headers["cache-control"], "no-store");
    assert.equal(
      result.headers.location,
      state === "SAFE" ? "https://example.com/" : "/p/testlink",
    );
    const preview = await agent.get("/api/preview/testlink").expect(200);
    assert.equal(preview.body.state, state);
    if (state === "BLOCKED") await agent.get("/go/testlink?v=1").expect(403);
    else
      await agent
        .get("/go/testlink?v=1")
        .expect(302)
        .expect("Location", "https://example.com/");
  }
  await agent
    .patch("/api/links/" + link.id)
    .set(headers(csrf))
    .send({ enabled: false })
    .expect(200);
  await agent.get("/testlink").expect(404);
  await agent
    .delete("/api/links/" + link.id)
    .set(headers(csrf))
    .expect(204);
  await agent.get("/api/preview/testlink").expect(404);
});
test("session ownership, CSRF, sign in/out and password hashing", async () => {
  const ctx = createApp(deps());
  const a = await newLink(ctx, "owned");
  const b = await signup(ctx.app);
  await b.agent.get("/api/links").expect(200, []);
  await b.agent
    .patch("/api/links/" + a.link.id)
    .set(headers(b.csrf))
    .send({ enabled: false })
    .expect(404);
  await b.agent
    .delete("/api/links/" + a.link.id)
    .set(headers(b.csrf))
    .expect(404);
  await b.agent.get("/api/links/" + a.link.id + "/analytics").expect(404);
  await a.agent
    .patch("/api/links/" + a.link.id)
    .set(headers())
    .send({ enabled: false })
    .expect(403);
  await a.agent
    .patch("/api/links/" + a.link.id)
    .set({ Origin: "https://evil.invalid", "X-CSRF-Token": a.csrf })
    .send({ enabled: false })
    .expect(403);
  const user = (
    await db.query("SELECT password_hash FROM users WHERE email=$1", [a.email])
  ).rows[0];
  assert.notEqual(user.password_hash, "strong-password-123");
  await a.agent.post("/api/logout").set(headers(a.csrf)).expect(204);
  await a.agent.get("/api/links").expect(401);
  await a.agent
    .post("/api/login")
    .set(headers())
    .send({ email: a.email, password: "incorrect-password" })
    .expect(401);
  await a.agent
    .post("/api/login")
    .set(headers())
    .send({ email: a.email, password: "strong-password-123" })
    .expect(200);
  await a.agent.get("/api/links").expect(200);
});
test("secure code clashes retry and reserved/custom collisions reject", async () => {
  const codes = ["Abc1234", "Abc1234", "Xyz5678"];
  const ctx = createApp({ ...deps(), generateCode: () => codes.shift()! });
  const u = await signup(ctx.app);
  const create = (code?: string) =>
    u.agent
      .post("/api/links")
      .set(headers(u.csrf))
      .send({ destination: "https://example.com/", ...(code ? { code } : {}) });
  const a = await create().expect(201);
  assert.equal(a.body.code, "Abc1234");
  const b = await create().expect(201);
  assert.equal(b.body.code, "Xyz5678");
  await create("login").expect(400);
  await create("Abc1234").expect(409);
});
test("Redis outage redirects from PostgreSQL and rejects stale cache after edit", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx, "redisdown");
  await db.query(
    "UPDATE links SET state='SAFE',revision=revision+1 WHERE id=$1",
    [u.link.id],
  );
  await u.agent
    .get("/redisdown")
    .expect(302)
    .expect("Location", "https://example.com/");
  const broken = makeRedis("redis://127.0.0.1:1");
  broken.on("error", () => {});
  const degraded = createApp({ ...deps(), redis: broken });
  await supertest(degraded.app)
    .get("/redisdown")
    .expect(302)
    .expect("Location", "https://example.com/");
  await degraded.store.update(u.link.owner_id, u.link.id, {
    destination: "https://other.example/",
  });
  await u.agent
    .get("/redisdown")
    .expect(302)
    .expect("Location", "/p/redisdown");
  await u.agent
    .get("/go/redisdown?v=1")
    .expect(302)
    .expect("Location", "/p/redisdown");
  broken.disconnect();
});
test("duplicate click events counted only once and pending stream message recovered", async () => {
  const ctx = createApp(deps());
  const { link } = await newLink(ctx, "clicktest");
  const worker = new QueueWorker(db, redis, new Scanner(fetcher, fake), 3, 0);
  await worker.init();
  const event = {
    id: randomUUID(),
    linkId: link.id,
    time: new Date().toISOString(),
    device: "mobile",
    referrer: "example.com",
  };
  await redis.xadd(streams.clicks, "*", "data", JSON.stringify(event));
  await redis.xreadgroup(
    "GROUP",
    "hopsentry-workers",
    "crashed",
    "COUNT",
    1,
    "STREAMS",
    streams.clicks,
    ">",
  );
  await worker.consume(streams.clicks);
  await redis.xadd(streams.clicks, "*", "data", JSON.stringify(event));
  await worker.consume(streams.clicks);
  assert.equal(
    (
      await db.query("SELECT count(*)::int AS n FROM clicks WHERE link_id=$1", [
        link.id,
      ])
    ).rows[0].n,
    1,
  );
});
test("version-fenced scan cannot overwrite a destination edited mid-scan", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx, "editrace");
  let start!: () => void, finish!: () => void;
  const started = new Promise<void>((r) => (start = r)),
    release = new Promise<void>((r) => (finish = r));
  const slow: PageFetcher = {
    fetch: async () => {
      start();
      await release;
      return fetcher.fetch("https://example.com/");
    },
  };
  const worker = new QueueWorker(db, redis, new Scanner(slow, fake));
  const scan = worker.scan(u.link.id, 1);
  await started;
  await u.agent
    .patch("/api/links/" + u.link.id)
    .set(headers(u.csrf))
    .send({ destination: "https://paypal-account.example.invalid/" })
    .expect(200);
  finish();
  await scan;
  const current = await ctx.store.get(u.link.owner_id, u.link.id);
  assert.equal(current.version, 2);
  assert.equal(current.state, "PENDING");
  await new QueueWorker(db, redis, new Scanner(fetcher, fake)).scan(
    u.link.id,
    2,
  );
  assert.equal(
    (await ctx.store.get(u.link.owner_id, u.link.id)).state,
    "SUSPICIOUS",
  );
});
test("AI timeout and invalid response exhaust retries into UNKNOWN", async () => {
  const slow: AI = {
    analyze: () => new Promise(() => {}),
    suggest: async () => "example",
  };
  const bad: AI = {
    analyze: async () => ({ riskScore: 123, summary: "safe", reasons: [] }),
    suggest: async () => "example",
  };
  for (const ai of [slow, bad]) {
    const ctx = createApp(deps());
    const u = await newLink(ctx);
    const worker = new QueueWorker(
      db,
      redis,
      new Scanner(fetcher, ai, async () => null, 5),
    );
    for (let n = 0; n < 3; n++) {
      await worker.scan(u.link.id, 1);
      await db.query("UPDATE scan_jobs SET ready_at=now() WHERE link_id=$1", [
        u.link.id,
      ]);
    }
    assert.equal(
      (await ctx.store.get(u.link.owner_id, u.link.id)).state,
      "UNKNOWN",
    );
  }
});
test("durable outbox dispatches and completes scans", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx, "async-scan");
  const worker = new QueueWorker(db, redis, new Scanner(fetcher, fake));
  await worker.init();
  await worker.dispatch();
  await worker.consume(streams.scans);
  assert.equal((await ctx.store.get(u.link.owner_id, u.link.id)).state, "SAFE");
});
test("login and signup are rate limited; creation is rate limited and no raw IP is stored", async () => {
  const ctx = createApp(deps());
  const { agent, csrf } = await signup(ctx.app);
  for (let i = 0; i < 10; i++)
    await agent
      .post("/api/login")
      .set(headers())
      .send({ email: "missing@example.com", password: "not-my-password" })
      .expect(401);
  await agent
    .post("/api/login")
    .set(headers())
    .send({ email: "missing@example.com", password: "not-my-password" })
    .expect(429);
  for (let i = 0; i < 40; i++)
    await agent
      .post("/api/links")
      .set(headers(csrf))
      .send({ destination: "https://example.com/" })
      .expect(201);
  await agent
    .post("/api/links")
    .set(headers(csrf))
    .send({ destination: "https://example.com/" })
    .expect(429);
  for (let i = 0; i < 9; i++)
    await agent
      .post("/api/signup")
      .set(headers())
      .send({
        email: "signup" + i + "@example.com",
        password: "strong-password-123",
      })
      .expect(201);
  await agent
    .post("/api/signup")
    .set(headers())
    .send({ email: "next@example.com", password: "strong-password-123" })
    .expect(429);
  const keys = await redis.keys("rate:*");
  assert.ok(keys.every((k) => /^rate:[a-z]+:[a-f0-9]{64}$/.test(k)));
});
test("worker crash leaves an expired job lease; next stream delivery recovers it", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx, "reclaimscan");
  const worker = new QueueWorker(db, redis, new Scanner(fetcher, fake), 3, 0);
  await db.query(
    "UPDATE scan_jobs SET state='running',attempts=1,lease_until=now()-interval '1 second',lease_token=$2 WHERE link_id=$1",
    [u.link.id, randomUUID()],
  );
  await worker.init();
  await worker.dispatch();
  await worker.consume(streams.scans);
  const job = (
    await db.query("SELECT state,attempts FROM scan_jobs WHERE link_id=$1", [
      u.link.id,
    ])
  ).rows[0];
  assert.equal(job.state, "done");
  assert.equal(job.attempts, 2);
  assert.equal((await ctx.store.get(u.link.owner_id, u.link.id)).state, "SAFE");
});
test("durable scan proceeds without Redis and an erased stream is not a lost scan", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx, "no-redis-scan");
  const broken = makeRedis("redis://127.0.0.1:1");
  broken.on("error", () => {});
  try {
    const worker = new QueueWorker(db, broken, new Scanner(fetcher, fake));
    // Simulate a successful enqueue followed by complete Redis data loss.
    await redis.flushdb();
    await worker.processDue();
    assert.equal(
      (await ctx.store.get(u.link.owner_id, u.link.id)).state,
      "SAFE",
    );
    assert.equal(
      (
        await db.query("SELECT state FROM scan_jobs WHERE link_id=$1", [
          u.link.id,
        ])
      ).rows[0].state,
      "done",
    );
  } finally {
    broken.disconnect();
  }
});
