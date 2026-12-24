import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import {
  PostgreSqlContainer,
  type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { Client, type Pool } from "pg";
import type { Redis } from "ioredis";
import supertest from "supertest";
import { makePool, makeRedis, migrate } from "../src/config.js";
import { createApp } from "../src/app.js";
import { FakeAI } from "../src/scanner.js";

let pg: StartedPostgreSqlContainer;
let db: Pool;
let admin: Client;
let redis: Redis;

before(
  async () => {
    pg = await new PostgreSqlContainer("postgres:16.11-alpine").start();
    db = makePool(pg.getConnectionUri());
    admin = new Client({ connectionString: pg.getConnectionUri() });
    await admin.connect();
    await migrate(db);
    // Redis is deliberately unavailable: redirects still must query fresh SQL state.
    redis = makeRedis("redis://127.0.0.1:1");
    redis.on("error", () => {});
  },
  { timeout: 180000 },
);

after(async () => {
  redis?.disconnect();
  await db?.end();
  await admin?.end();
  await pg?.stop();
});

test("terminating a real idle PostgreSQL connection does not kill health or redirect", async () => {
  const { app } = createApp({
    db,
    redis,
    ai: new FakeAI(),
    origin: "http://localhost:8080",
    rateKey: "synthetic-test-key-32-characters-long",
    secure: false,
    demo: true,
    fakeAI: true,
  });
  const user = randomUUID();
  await admin.query(
    "INSERT INTO users(id,email,password_hash) VALUES($1,$2,$3)",
    [user, "postgres-recovery@example.com", "unused"],
  );
  await admin.query(
    "INSERT INTO links(id,owner_id,code,destination,state) VALUES($1,$2,$3,$4,'SAFE')",
    [randomUUID(), user, "recovery", "https://example.com/"],
  );

  const req = supertest(app);
  await req.get("/health").expect(200, { status: "ok" });
  const connection = await db.connect();
  const originalPid = (await connection.query("SELECT pg_backend_pid() AS pid"))
    .rows[0].pid;
  connection.release();
  assert.ok(db.idleCount > 0);

  // Do not register an error listener in the test: that would mask the fatal
  // unhandled pool error this regression is asserting against.
  let timer: ReturnType<typeof setTimeout>;
  const removed = new Promise<void>((resolve, reject) => {
    timer = setTimeout(
      () => reject(new Error("Idle connection was not removed")),
      5000,
    );
    db.once("remove", () => {
      clearTimeout(timer);
      resolve();
    });
  });
  const killed = await admin.query(
    "SELECT pg_terminate_backend($1) AS terminated",
    [originalPid],
  );
  assert.equal(killed.rows[0].terminated, true);
  await removed;

  await req.get("/health").expect(200, { status: "ok" });
  await req
    .get("/recovery")
    .expect(302)
    .expect("Location", "https://example.com/");
  const replacementPid = (await db.query("SELECT pg_backend_pid() AS pid"))
    .rows[0].pid;
  assert.notEqual(replacementPid, originalPid);
});
