import { test } from "node:test";
import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import type { Pool, PoolClient } from "pg";
import { transaction } from "../src/config.js";

function fakePool(query: (sql: string) => Promise<unknown>) {
  const events = new EventEmitter();
  const releases: (Error | boolean | undefined)[] = [];
  const client = Object.assign(events, {
    query,
    release(error?: Error | boolean) {
      releases.push(error);
    },
  });
  const pool = {
    connect: async () => client as unknown as PoolClient,
  } as unknown as Pool;
  return { events, releases, pool };
}

test("failed rollback preserves the original error and discards the client", async () => {
  const original = new Error("original operation problem");
  const rollback = new Error("rollback problem");
  const queries: string[] = [];
  const { events, releases, pool } = fakePool(async (sql) => {
    queries.push(sql);
    if (sql === "ROLLBACK") throw rollback;
  });
  await assert.rejects(
    transaction(pool, async () => {
      throw original;
    }),
    (error) => error === original,
  );
  assert.deepEqual(queries, ["BEGIN", "ROLLBACK"]);
  assert.equal(releases.length, 1);
  assert.ok(releases[0] instanceof Error, "broken client must be discarded");
  assert.equal(events.listenerCount("error"), 0);
});

test("checkout error is handled and causes discard without masking the caller error", async () => {
  const lost = new Error("connection lost");
  const original = new Error("caller error");
  const { events, releases, pool } = fakePool(async () => {});
  await assert.rejects(
    transaction(pool, async () => {
      events.emit("error", lost);
      throw original;
    }),
    (error) => error === original,
  );
  assert.equal(releases.length, 1);
  assert.ok(releases[0] instanceof Error, "broken client must be discarded");
  assert.equal(events.listenerCount("error"), 0);
});

test("ordinary successful and rolled-back transactions return healthy clients", async () => {
  const queries: string[] = [];
  const { events, releases, pool } = fakePool(async (sql) => {
    queries.push(sql);
  });
  assert.equal(
    await transaction(pool, async () => {
      assert.equal(events.listenerCount("error"), 1);
      return 42;
    }),
    42,
  );
  const original = new Error("ordinary caller failure");
  await assert.rejects(
    transaction(pool, async () => {
      throw original;
    }),
    (error) => error === original,
  );
  assert.deepEqual(queries, ["BEGIN", "COMMIT", "BEGIN", "ROLLBACK"]);
  assert.deepEqual(releases, [undefined, undefined]);
  assert.equal(events.listenerCount("error"), 0);
});
