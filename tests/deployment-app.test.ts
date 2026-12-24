import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import {
  PostgreSqlContainer,
  type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { GenericContainer, type StartedTestContainer } from "testcontainers";
import supertest from "supertest";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
import { makePool, makeRedis, migrate } from "../src/config.js";
import { createApp } from "../src/app.js";
import { FakeAI } from "../src/scanner.js";

let pg: StartedPostgreSqlContainer,
  rd: StartedTestContainer,
  db: Pool,
  redis: Redis;
const origin = "http://localhost:8080";
const headers = { Origin: origin };
const deps = () => ({
  db,
  redis,
  ai: new FakeAI(),
  origin,
  rateKey: "test-key-32-characters-long-12345",
  secure: false,
  demo: true,
  fakeAI: true,
});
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
after(async () => {
  redis?.disconnect();
  await db?.end();
  await rd?.stop();
  await pg?.stop();
});

test("signup can close without preventing existing user login", async () => {
  const credentials = {
    email: "existing@example.com",
    password: "strong-password-123",
  };
  await supertest(createApp(deps()).app)
    .post("/api/signup")
    .set(headers)
    .send(credentials)
    .expect(201);
  const closed = supertest(
    createApp({ ...deps(), signupEnabled: false } as Parameters<
      typeof createApp
    >[0]).app,
  );
  await closed
    .post("/api/signup")
    .set(headers)
    .send({ ...credentials, email: "new@example.com" })
    .expect(403);
  await closed.post("/api/login").set(headers).send(credentials).expect(200);
  assert.equal(
    (await db.query("SELECT count(*) FROM users WHERE email='new@example.com'"))
      .rows[0].count,
    "0",
  );
});

test("successful link creation and editing wake scan polling, rejected writes do not", async () => {
  let wakes = 0;
  const app = createApp({
    ...deps(),
    wakeScanWorker: () => {
      wakes++;
    },
  } as Parameters<typeof createApp>[0]).app;
  const agent = supertest.agent(app);
  const signup = await agent
    .post("/api/signup")
    .set(headers)
    .send({ email: "wake@example.com", password: "strong-password-123" })
    .expect(201);
  const auth = { ...headers, "X-CSRF-Token": signup.body.csrf };
  await agent
    .post("/api/links")
    .set(auth)
    .send({ destination: "https://example.com/", code: "health" })
    .expect(400);
  assert.equal(wakes, 0);
  const created = await agent
    .post("/api/links")
    .set(auth)
    .send({ destination: "https://example.com/", code: "wake-test" })
    .expect(201);
  assert.equal(wakes, 1);
  await agent
    .patch("/api/links/" + created.body.id)
    .set(auth)
    .send({ destination: "https://example.org/" })
    .expect(200);
  assert.equal(wakes, 2);
  await agent
    .patch("/api/links/" + created.body.id)
    .set(headers)
    .send({ enabled: false })
    .expect(403);
  assert.equal(wakes, 2);
});

test("trusted-hop chain stops at real visitor; spoofed leftmost XFF cannot reset login limit", async () => {
  await redis.flushdb();
  const app = supertest(
    createApp({ ...deps(), trustedProxyCidrs: ["loopback", "192.0.2.10/32"] })
      .app,
  );
  for (let i = 1; i <= 10; i++) {
    await app
      .post("/api/login")
      .set(headers)
      .set("X-Forwarded-For", "198.51.100." + i + ", 203.0.113.25, 192.0.2.10")
      .send({
        email: "spoof-" + i + "@example.com",
        password: "wrong-password",
      })
      .expect(401);
  }
  await app
    .post("/api/login")
    .set(headers)
    .set("X-Forwarded-For", "198.51.100.99, 203.0.113.25, 192.0.2.10")
    .send({ email: "spoof-11@example.com", password: "wrong-password" })
    .expect(429);
  await app
    .post("/api/login")
    .set(headers)
    .set("X-Forwarded-For", "198.51.100.99, 203.0.113.26, 192.0.2.10")
    .send({ email: "independent@example.com", password: "wrong-password" })
    .expect(401);
});

test("liveness endpoint is independent of database and Redis and not a short code", async () => {
  const noDb = {
    query: async () => {
      throw new Error("unexpected database query");
    },
  } as unknown as Pool;
  const app = supertest(createApp({ ...deps(), db: noDb }).app);
  await app
    .get("/api/live")
    .expect(200, { status: "ok" })
    .expect("Cache-Control", "no-store");
});
