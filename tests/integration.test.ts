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
    else {
      await agent
        .get("/go/testlink?v=1")
        .expect(302)
        .expect("Location", "/p/testlink");
      await agent
        .post("/go/testlink")
        .set({ Origin: origin, "Sec-Fetch-Site": "same-origin" })
        .type("form")
        .send({ token: preview.body.continue_token })
        .expect(302)
        .expect("Location", "https://example.com/");
    }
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
test("owner analytics groups actual clicks by UTC date, device and referrer", async () => {
  const ctx = createApp(deps());
  const owner = await newLink(ctx, "analytics-owner");
  const other = await newLink(ctx, "analytics-other");
  const path = "/api/links/" + owner.link.id + "/analytics";
  const empty = await owner.agent.get(path).expect(200);
  assert.deepEqual(empty.body, { days: [], devices: [], referrers: [] });
  await db.query(
    "UPDATE links SET created_at='2020-01-01T00:00:00Z' WHERE id=$1",
    [owner.link.id],
  );
  for (const [time, device, referrer] of [
    ["2026-01-01T23:59:00Z", "mobile", "example.com"],
    ["2026-01-02T00:01:00Z", "mobile", "example.com"],
    ["2026-01-02T12:00:00Z", "desktop", "direct"],
  ] as const) {
    await saveClick(db, {
      id: randomUUID(),
      linkId: owner.link.id,
      time,
      device,
      referrer,
    });
  }
  await saveClick(db, {
    id: randomUUID(),
    linkId: other.link.id,
    time: "2026-01-02T12:00:00Z",
    device: "tablet",
    referrer: "other.example.com",
  });
  const result = await owner.agent.get(path).expect(200);
  assert.deepEqual(
    result.body.days.map((row: { day: string; count: number }) => ({
      day: row.day.slice(0, 10),
      count: row.count,
    })),
    [
      { day: "2026-01-01", count: 1 },
      { day: "2026-01-02", count: 2 },
    ],
  );
  assert.deepEqual(result.body.devices, [
    { label: "mobile", count: 2 },
    { label: "desktop", count: 1 },
  ]);
  assert.deepEqual(result.body.referrers, [
    { label: "example.com", count: 2 },
    { label: "direct", count: 1 },
  ]);
  await other.agent.get(path).expect(404);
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

test("C1: a guessed go URL cannot bypass a pending or suspicious warning", async () => {
  const ctx = createApp(deps());
  const { agent, link } = await newLink(ctx, "warning-gate");
  for (const state of ["PENDING", "UNKNOWN", "SUSPICIOUS"]) {
    await db.query(
      "UPDATE links SET state=$1,revision=revision+1 WHERE id=$2",
      [state, link.id],
    );
    await agent
      .get("/go/warning-gate?v=1")
      .expect(302)
      .expect("Location", "/p/warning-gate");
  }
});

test("C1: continuation requires a same-origin POST token for the current verdict", async (t) => {
  const ctx = createApp(deps());
  const { agent, link } = await newLink(ctx, "revision-gate");
  const preview = () => agent.get("/api/preview/revision-gate").expect(200);
  const go = (token: string, site = "same-origin") =>
    agent
      .post("/go/revision-gate")
      .set({ Origin: origin, "Sec-Fetch-Site": site })
      .type("form")
      .send({ token });
  const pending = (await preview()).body.continue_token;
  assert.equal(typeof pending, "string");
  await go("").expect(302).expect("Location", "/p/revision-gate");
  await go(pending, "cross-site")
    .expect(302)
    .expect("Location", "/p/revision-gate");
  await db.query(
    "UPDATE links SET state='SUSPICIOUS',revision=revision+1 WHERE id=$1",
    [link.id],
  );
  await go(pending).expect(302).expect("Location", "/p/revision-gate");
  const latest = (await preview()).body.continue_token;
  await go(latest + "x")
    .expect(302)
    .expect("Location", "/p/revision-gate");
  const future = Date.now() + 10 * 60 * 1000;
  const clock = t.mock.method(Date, "now", () => future);
  try {
    await go(latest).expect(302).expect("Location", "/p/revision-gate");
  } finally {
    clock.mock.restore();
  }
  await go((await preview()).body.continue_token)
    .expect(302)
    .expect("Location", "https://example.com/");
  await db.query(
    "UPDATE links SET state='BLOCKED',revision=revision+1 WHERE id=$1",
    [link.id],
  );
  assert.equal((await preview()).body.continue_token, null);
  await go(latest).expect(403);
});

test("H2: explicitly trusted proxy addresses permit independent visitors, not spoofed direct clients", async () => {
  const proxyDeps = { ...deps(), trustedProxyCidrs: ["loopback"] };
  const proxied = supertest(createApp(proxyDeps).app);
  for (let i = 1; i <= 14; i++) {
    await proxied
      .post("/api/login")
      .set(headers())
      .set("X-Forwarded-For", "198.51.100." + i)
      .send({
        email: "visitor" + i + "@example.com",
        password: "wrong-password",
      })
      .expect(401);
  }
  await redis.flushdb();
  const direct = supertest(createApp(deps()).app);
  for (let i = 1; i <= 10; i++)
    await direct
      .post("/api/login")
      .set(headers())
      .set("X-Forwarded-For", "198.51.100." + i)
      .send({
        email: "direct" + i + "@example.com",
        password: "wrong-password",
      })
      .expect(401);
  await direct
    .post("/api/login")
    .set(headers())
    .set("X-Forwarded-For", "198.51.100.11")
    .send({ email: "direct11@example.com", password: "wrong-password" })
    .expect(429);
});

test("H2: distributed login attempts and link creation cannot evade account/user limits", async () => {
  const proxyDeps = { ...deps(), trustedProxyCidrs: ["loopback"] };
  const ctx = createApp(proxyDeps);
  const u = await signup(ctx.app);
  for (let i = 1; i <= 50; i++)
    await u.agent
      .post("/api/login")
      .set(headers())
      .set("X-Forwarded-For", "198.51.100." + i)
      .send({ email: u.email, password: "wrong-password" })
      .expect(401);
  await u.agent
    .post("/api/login")
    .set(headers())
    .set("X-Forwarded-For", "198.51.100.51")
    .send({ email: u.email, password: "wrong-password" })
    .expect(429);
  for (let i = 1; i <= 40; i++)
    await u.agent
      .post("/api/links")
      .set(headers(u.csrf))
      .set("X-Forwarded-For", "198.51.100." + i)
      .send({ destination: "https://example.com/" })
      .expect(201);
  await u.agent
    .post("/api/links")
    .set(headers(u.csrf))
    .set("X-Forwarded-For", "198.51.100.41")
    .send({ destination: "https://example.com/" })
    .expect(429);
});

test("H3: edits are rate limited and superseded scan jobs are removed atomically", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx);
  for (let i = 0; i < 20; i++)
    await u.agent
      .patch("/api/links/" + u.link.id)
      .set(headers(u.csrf))
      .send({ destination: "https://example.com/" + i })
      .expect(200);
  await u.agent
    .patch("/api/links/" + u.link.id)
    .set(headers(u.csrf))
    .send({ destination: "https://example.com/21" })
    .expect(429);
  const jobs = (
    await db.query("SELECT version FROM scan_jobs WHERE link_id=$1", [
      u.link.id,
    ])
  ).rows;
  assert.deepEqual(jobs, [{ version: 21 }]);
});

test("H3: user cannot exceed the 100-link quota even using the store concurrently", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx);
  await db.query(
    "INSERT INTO links(id,owner_id,code,destination) SELECT gen_random_uuid(),$1,'quota-'||i,'https://example.com/' FROM generate_series(1,98) i",
    [u.link.owner_id],
  );
  const results = await Promise.allSettled(
    Array.from({ length: 8 }, (_, i) =>
      ctx.store.create(u.link.owner_id, "https://example.com/", "capped-" + i),
    ),
  );
  assert.equal(results.filter((r) => r.status === "fulfilled").length, 1);
  assert.equal(
    Number(
      (
        await db.query("SELECT count(*) FROM links WHERE owner_id=$1", [
          u.link.owner_id,
        ])
      ).rows[0].count,
    ),
    100,
  );
});

test("H5: click flood is bounded, while all visitor redirects succeed", async () => {
  const ctx = createApp(deps());
  const u = await newLink(ctx, "click-cap");
  await db.query(
    "UPDATE links SET state='SAFE',revision=revision+1 WHERE id=$1",
    [u.link.id],
  );
  for (let i = 0; i < 80; i++)
    await u.agent
      .get("/click-cap")
      .expect(302)
      .expect("Location", "https://example.com/");
  assert.ok(
    (await redis.xlen(streams.clicks)) <= 60,
    "visitor click counting limit not enforced",
  );
});

test("H5: stream storage is bounded and worker persists more than one 20-message batch", async () => {
  const { recordClick } = await import("../src/queue.js");
  const ctx = createApp(deps());
  const u = await newLink(ctx);
  const worker = new QueueWorker(db, redis, new Scanner(fetcher, fake));
  await worker.init();
  const events = Array.from({ length: 1100 }, () => ({
    id: randomUUID(),
    linkId: u.link.id,
    time: new Date().toISOString(),
    device: "mobile",
    referrer: "example.com",
  }));
  // Sequential publication avoids testing a mocked store or exceeding client buffer limits.
  for (const event of events) await recordClick(db, redis, event);
  assert.ok(
    (await redis.xlen(streams.clicks)) <= 1000,
    "click backlog exceeded its declared cap",
  );
  await worker.consume(streams.clicks);
  const count = Number(
    (
      await db.query("SELECT count(*) FROM clicks WHERE link_id=$1", [
        u.link.id,
      ])
    ).rows[0].count,
  );
  assert.ok(count > 20, "worker did not drain more than one old batch");
});

test("R1: an authenticated continuation API response returns the authorized destination as JSON", async () => {
  const ctx = createApp(deps());
  const { agent, link } = await newLink(ctx, "jsoncontinue");
  const preview = await agent.get("/api/preview/jsoncontinue").expect(200);
  const token = preview.body.continue_token;
  const go = (value: string, site = "same-origin") =>
    agent
      .post("/go/jsoncontinue")
      .set({
        Origin: origin,
        "Sec-Fetch-Site": site,
        Accept: "application/json",
      })
      .send({ token: value });
  await go(token)
    .expect(200)
    .expect("Cache-Control", "no-store")
    .expect({ destination: "https://example.com/" });
  await go(token + "invalid").expect(409);
  await go(token, "cross-site").expect(409);
  await agent
    .post("/go/jsoncontinue")
    .set({ Origin: origin, Accept: "application/json" })
    .send({ token })
    .expect(409);
  await db.query(
    "UPDATE links SET state='SUSPICIOUS',revision=revision+1 WHERE id=$1",
    [link.id],
  );
  await go(token).expect(409);
  const current = (await agent.get("/api/preview/jsoncontinue").expect(200))
    .body.continue_token;
  await go(current).expect(200).expect({ destination: "https://example.com/" });
  await db.query(
    "UPDATE links SET state='BLOCKED',revision=revision+1 WHERE id=$1",
    [link.id],
  );
  await go(current).expect(403);
});

test("R2: a remote attacker cannot lock a victim out after ten failed guesses", async () => {
  const proxyDeps = { ...deps(), trustedProxyCidrs: ["loopback"] };
  const ctx = createApp(proxyDeps);
  const u = await signup(ctx.app);
  for (let i = 0; i < 10; i++) {
    await u.agent
      .post("/api/login")
      .set(headers())
      .set("X-Forwarded-For", "198.51.100.60")
      .send({ email: u.email, password: "bad-password-123" })
      .expect(401);
  }
  await u.agent
    .post("/api/login")
    .set(headers())
    .set("X-Forwarded-For", "198.51.100.60")
    .send({ email: u.email, password: "bad-password-123" })
    .expect(429);
  await u.agent
    .post("/api/login")
    .set(headers())
    .set("X-Forwarded-For", "198.51.100.61")
    .send({ email: u.email, password: "strong-password-123" })
    .expect(200);
});

test("R2: successful logins do not consume the failed-login allowance", async () => {
  const ctx = createApp(deps());
  const u = await signup(ctx.app);
  for (let i = 0; i < 12; i++)
    await u.agent
      .post("/api/login")
      .set(headers())
      .send({ email: u.email, password: "strong-password-123" })
      .expect(200);
  for (let i = 0; i < 10; i++)
    await u.agent
      .post("/api/login")
      .set(headers())
      .send({ email: u.email, password: "bad-password-123" })
      .expect(401);
  await u.agent
    .post("/api/login")
    .set(headers())
    .send({ email: u.email, password: "bad-password-123" })
    .expect(429);
});

test("R2: distributed failure budget is independent of IP and preserves legitimate login", async () => {
  const proxyDeps = { ...deps(), trustedProxyCidrs: ["loopback"] };
  const ctx = createApp(proxyDeps);
  const u = await signup(ctx.app);
  for (let i = 1; i <= 50; i++)
    await u.agent
      .post("/api/login")
      .set(headers())
      .set("X-Forwarded-For", "198.51.100." + i)
      .send({ email: u.email, password: "bad-password-123" })
      .expect(401);
  await u.agent
    .post("/api/login")
    .set(headers())
    .set("X-Forwarded-For", "198.51.100.51")
    .send({ email: u.email, password: "bad-password-123" })
    .expect(429);
  await u.agent
    .post("/api/login")
    .set(headers())
    .set("X-Forwarded-For", "198.51.100.52")
    .send({ email: u.email, password: "strong-password-123" })
    .expect(200);
});

test("dashboard config, session restore and AI code suggestion API", async () => {
  const ctx = createApp(deps());
  const guest = supertest.agent(ctx.app);
  await guest.get("/api/config").expect(200, { demo: true, fakeAI: true });
  await guest.get("/api/me").expect(401);
  await guest.post("/api/suggest").set(headers())
    .send({ destination: "https://example.com/" }).expect(401);
  const owner = await signup(ctx.app);
  await owner.agent.get("/api/me").expect(200, {
    email: owner.email, csrf: owner.csrf,
  });
  await owner.agent.post("/api/suggest").set(headers())
    .send({ destination: "https://example.com/" }).expect(403);
  await owner.agent.post("/api/suggest").set(headers(owner.csrf))
    .send({ destination: "file:///etc/passwd" }).expect(400);
  await owner.agent.post("/api/suggest").set(headers(owner.csrf))
    .send({ destination: "https://example.com/" }).expect(200, { code: "example-link" });
  await owner.agent.get("/api/links").expect(200, []);
  await owner.agent.post("/api/logout").set(headers(owner.csrf)).expect(204);
  await owner.agent.get("/api/me").expect(401);
});

test("dashboard owner can list, edit, re-enable and delete a persisted link", async () => {
  const ctx = createApp(deps());
  const owner = await newLink(ctx, "dashboard-lifecycle");
  const path = "/api/links/" + owner.link.id;
  const list = async () => (await owner.agent.get("/api/links").expect(200)).body;
  assert.equal((await list())[0].id, owner.link.id);
  const update = (patch: object) => owner.agent.patch(path)
    .set(headers(owner.csrf)).send(patch).expect(200);
  await db.query("UPDATE links SET state='SAFE',revision=revision+1 WHERE id=$1", [owner.link.id]);
  await owner.agent.get("/dashboard-lifecycle").expect(302).expect("Location", "https://example.com/");
  assert.equal((await update({ enabled: false })).body.enabled, false);
  await owner.agent.get("/dashboard-lifecycle").expect(404);
  assert.equal((await update({ enabled: true })).body.enabled, true);
  await owner.agent.get("/dashboard-lifecycle").expect(302).expect("Location", "https://example.com/");
  const edited = await update({ destination: "https://paypal-account.example.invalid/" });
  assert.equal(edited.body.state, "PENDING");
  assert.equal(edited.body.version, 2);
  assert.equal((await list())[0].destination, "https://paypal-account.example.invalid/");
  await owner.agent.get("/dashboard-lifecycle").expect(302).expect("Location", "/p/dashboard-lifecycle");
  await saveClick(db, { id: randomUUID(), linkId: owner.link.id, time: "2026-01-01T12:00:00Z", device: "desktop", referrer: "direct" });
  await owner.agent.delete(path).set(headers(owner.csrf)).expect(204);
  assert.deepEqual(await list(), []);
  await owner.agent.get(path + "/analytics").expect(404);
  await owner.agent.get("/dashboard-lifecycle").expect(404);
  assert.equal((await db.query("SELECT count(*)::int AS n FROM clicks WHERE link_id=$1", [owner.link.id])).rows[0].n, 0);
});

const suggestionReply = (code: string, finishReason = "STOP") =>
  new Response(JSON.stringify({
    candidates: [{ finishReason, content: { parts: [{ text: JSON.stringify({ code }) }] } }],
  }), { status: 200 });

test("live suggestion retries a provider HTTP error, incomplete reply or invalid code once", async (t) => {
  const { GeminiAI } = await import("../src/scanner.js");
  for (const [name, initial] of [
    ["provider HTTP 503", () => new Response("private provider text", { status: 503 })],
    ["incomplete candidate", () => suggestionReply("example", "MAX_TOKENS")],
    ["invalid JSON", () => new Response(JSON.stringify({ candidates: [{ finishReason: "STOP", content: { parts: [{ text: "not JSON" }] } }] }))],
    ["invalid code", () => suggestionReply("bad code!")],
    ["reserved code", () => suggestionReply("dashboard")],
  ] as const) {
    await t.test(name, async () => {
      let calls = 0;
      const warnings: unknown[][] = [];
      const spy = t.mock.method(console, "warn", (...args: unknown[]) => { warnings.push(args); });
      try {
        const ai = new GeminiAI("test-secret-key", "test-model", async () =>
          ++calls === 1 ? initial() : suggestionReply("example-review"));
        const ctx = createApp({ ...deps(), ai });
        const owner = await signup(ctx.app);
        await owner.agent.post("/api/suggest").set(headers(owner.csrf))
          .send({ destination: "https://example.com/" })
          .expect(200, { code: "example-review" });
        assert.equal(calls, 2);
        assert.ok(warnings.length > 0);
        const logged = JSON.stringify(warnings);
        assert.doesNotMatch(logged, /test-secret-key|private provider text|not JSON|bad code!/);
        if (name === "provider HTTP 503") assert.match(logged, /503/);
      } finally { spy.mock.restore(); }
    });
  }
});

test("live suggestion provides a labeled valid hostname fallback after two provider failures", async () => {
  const { GeminiAI } = await import("../src/scanner.js");
  let calls = 0;
  const ai = new GeminiAI("test-secret-key", "test-model", async () => {
    calls++;
    return new Response("sensitive fake response", { status: 429 });
  });
  const ctx = createApp({ ...deps(), ai });
  const owner = await signup(ctx.app);
  const result = await owner.agent.post("/api/suggest").set(headers(owner.csrf))
    .send({ destination: "https://example.com/" }).expect(200);
  assert.deepEqual(result.body, { code: "example-link", source: "fallback" });
  assert.equal(calls, 2);
  // Truly invalid input remains a 400 and never reaches Gemini.
  await owner.agent.post("/api/suggest").set(headers(owner.csrf))
    .send({ destination: "file:///etc/passwd" }).expect(400);
  assert.equal(calls, 2);
  await owner.agent.post("/api/links").set(headers(owner.csrf))
    .send({ destination: "https://example.com/", code: result.body.code }).expect(201);
});

test("live suggestion bounds both timed-out attempts and returns fallback within the total budget", async () => {
  const { GeminiAI } = await import("../src/scanner.js");
  let calls = 0, aborted = 0;
  const ai = new GeminiAI("test-secret-key", "test-model", async (_url, options) => {
    calls++;
    return new Promise<Response>((_resolve, reject) => {
      const signal = options?.signal;
      assert.ok(signal);
      signal.addEventListener("abort", () => { aborted++; reject(signal.reason); }, { once: true });
    });
  });
  const ctx = createApp({ ...deps(), ai });
  const owner = await signup(ctx.app);
  const started = performance.now();
  const result = await owner.agent.post("/api/suggest").set(headers(owner.csrf))
    .send({ destination: "https://example.com/" }).expect(200);
  const elapsed = performance.now() - started;
  assert.deepEqual(result.body, { code: "example-link", source: "fallback" });
  assert.equal(calls, 2);
  assert.equal(aborted, 2);
  assert.ok(elapsed < 10000, "suggestion exceeded 10-second total deadline: " + elapsed);
});

test("malformed percent encoding returns 400 without exposing raw errors", async () => {
  const ctx = createApp(deps());
  await supertest(ctx.app).get("/%").expect(400, { error: "Invalid request or destination" });
});

test("oversized body returns 413 and unsupported charset/encoding return 415", async (t) => {
  const ctx = createApp(deps());
  const request = () => supertest(ctx.app).post("/api/signup").set(headers());
  await t.test("body above 16 KB", async () => {
    await request().send({ email: "a@example.com", password: "x".repeat(40000) }).expect(413);
  });
  await t.test("unsupported charset", async () => {
    await request().set("Content-Type", "application/json; charset=iso-8859-1")
      .send('{"email":"a@example.com","password":"long-password"}').expect(415);
  });
  await t.test("unsupported encoding", async () => {
    await request().set("Content-Type", "application/json").set("Content-Encoding", "not-an-encoding")
      .send('{"email":"a@example.com","password":"long-password"}').expect(415);
  });
});

test("NUL byte in a public code returns 404, never a database error", async (t) => {
  const ctx = createApp(deps());
  for (const path of ["/bad%00code", "/api/preview/bad%00code", "/go/bad%00code"]) {
    await t.test(path, async () => {
      await supertest(ctx.app).get(path).expect(404);
    });
  }
});
