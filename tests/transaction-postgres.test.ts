import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import {
  PostgreSqlContainer,
  type StartedPostgreSqlContainer,
} from "@testcontainers/postgresql";
import { Client, type Pool } from "pg";
import type { Redis } from "ioredis";
import supertest from "supertest";
import { makePool, makeRedis, migrate, transaction } from "../src/config.js";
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

test(
  "terminating an open PostgreSQL transaction preserves the caller error and process recovery",
  { timeout: 15000 },
  async () => {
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
    const req = supertest(app);
    await req.get("/health").expect(200, { status: "ok" });

    let originalPid: number | undefined;
    let originalError: unknown;
    const operation = transaction(db, async (client) => {
      originalPid = (await client.query("SELECT pg_backend_pid() AS pid"))
        .rows[0].pid;
      // Wait until the connection has ended before sending a new query. Do not
      // add a client error listener: it would mask the unhandled event regression.
      let timer: ReturnType<typeof setTimeout>;
      const ended = new Promise<void>((resolve, reject) => {
        timer = setTimeout(
          () => reject(new Error("Connection did not end")),
          5000,
        );
        client.once("end", () => {
          clearTimeout(timer);
          resolve();
        });
      });
      const killed = await admin.query(
        "SELECT pg_terminate_backend($1) AS terminated",
        [originalPid],
      );
      assert.equal(killed.rows[0].terminated, true);
      await ended;
      try {
        await client.query("SELECT 1");
      } catch (error) {
        originalError = error;
        throw error;
      }
      assert.fail("Dead transaction unexpectedly accepted a query");
    });
    await assert.rejects(
      operation,
      (error) => originalError !== undefined && error === originalError,
    );
    assert.ok(originalError instanceof Error);
    await req.get("/health").expect(200, { status: "ok" });
    const replacementPid = await transaction(
      db,
      async (client) =>
        (await client.query("SELECT pg_backend_pid() AS pid")).rows[0].pid,
    );
    assert.notEqual(replacementPid, originalPid);
  },
);
