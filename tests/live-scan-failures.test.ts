import { after, before, test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { PostgreSqlContainer, type StartedPostgreSqlContainer } from "@testcontainers/postgresql";
import { GenericContainer, type StartedTestContainer } from "testcontainers";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
import { makePool, makeRedis, migrate } from "../src/config.js";
import { parseDestination, pinnedRequest, SafeFetcher, UnsafeUrl, type PageFetcher } from "../src/fetcher.js";
import { Scanner, FakeAI } from "../src/scanner.js";
import { QueueWorker } from "../src/queue.js";

let pg: StartedPostgreSqlContainer, rd: StartedTestContainer;
let db: Pool, redis: Redis;
const secret = "PRIVATE-FAILURE-TOKEN-123";
const destination = "https://ordinary.example/";
const resolvePublic = async () => [{ address: "93.184.216.34", family: 4 }];
const errorWithCode = (code: string) =>
  Object.assign(new Error("Untrusted diagnostic " + secret), { code });

before(async () => {
  pg = await new PostgreSqlContainer("postgres:16.11-alpine").start();
  rd = await new GenericContainer("redis:7.4.7-alpine").withExposedPorts(6379).start();
  db = makePool(pg.getConnectionUri());
  redis = makeRedis("redis://" + rd.getHost() + ":" + rd.getMappedPort(6379));
  redis.on("error", () => {});
  await redis.connect();
  await migrate(db);
}, { timeout: 180000 });

after(async () => {
  redis?.disconnect();
  await db?.end();
  await rd?.stop();
  await pg?.stop();
});

async function failedScan(fetcher: PageFetcher, expected: RegExp, attempts = 3) {
  const owner = randomUUID();
  const id = randomUUID();
  await db.query("INSERT INTO users(id,email,password_hash) VALUES($1,$2,'unused')", [owner, owner + "@example.com"]);
  await db.query("INSERT INTO links(id,owner_id,code,destination) VALUES($1,$2,$3,$4)", [id, owner, id, destination]);
  await db.query("INSERT INTO scan_jobs(link_id,version) VALUES($1,1)", [id]);
  const worker = new QueueWorker(db, redis, new Scanner(fetcher, new FakeAI(), async () => 400), attempts);
  for (let n = 1; n <= attempts; n++) {
    await worker.scan(id, 1);
    const row = (await db.query(`
      SELECT l.state,l.risk_score,l.reasons,l.summary,l.final_url,j.state AS job_state,j.attempts
      FROM links l JOIN scan_jobs j ON j.link_id=l.id WHERE l.id=$1
    `, [id])).rows[0];
    assert.equal(row.attempts, n);
    assert.ok(!JSON.stringify(row).includes(secret), "raw error detail leaked to the stored scan result");
    if (n < attempts) {
      assert.equal(row.state, "PENDING");
      assert.equal(row.job_state, "queued");
      await db.query("UPDATE scan_jobs SET ready_at=now() WHERE link_id=$1", [id]);
    } else {
      assert.equal(row.state, "UNKNOWN");
      assert.equal(row.job_state, "done");
      assert.equal(row.risk_score, null);
      assert.equal(row.final_url, null);
      assert.match(JSON.stringify(row.reasons), expected);
    }
  }
}

for (const [name, code, expected] of [
  ["transport timeout", "ETIMEDOUT", /timed out|timeout/i],
  ["certificate", "CERT_HAS_EXPIRED", /certificate/i],
  ["DNS not found", "ENOTFOUND", /site not found|domain.*not found/i],
  ["connection refused", "ECONNREFUSED", /refused/i],
] as const) {
  test(name + " gets a safe final reason after retries", async () => {
    const fetcher = name === "DNS not found"
      ? new SafeFetcher(async () => { throw errorWithCode(code); })
      : new SafeFetcher(resolvePublic, async () => { throw errorWithCode(code); });
    await failedScan(fetcher, expected);
  });
}

for (const [status, expected] of [[404, /not found/i], [403, /refused|denied/i]] as const) {
  test("HTTP " + status + " gets a safe final reason", async () => {
    await failedScan(new SafeFetcher(resolvePublic, async () => ({
      status, contentType: "text/html", text: secret,
    })), expected);
  });
}

test("unknown errors remain generic and never reveal their message", async () => {
  await failedScan({ fetch: async () => { throw new Error(secret); } }, /could not finish|failed|unavailable/i);
});

test("the real fetch deadline gets a safe final timeout reason", { timeout: 15000 }, async () => {
  await failedScan(new SafeFetcher(() => new Promise(() => {})), /timed out|timeout/i, 1);
});

test("the actual byte limit gets a safe page-too-large reason", async () => {
  const server = http.createServer((_req, res) => {
    res.setHeader("content-type", "text/html");
    res.end("x".repeat(1024 * 1024 + 1));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  try {
    const port = (server.address() as AddressInfo).port;
    // Exercise the pinned transport byte-limit logic with a private fixture.
    // No production SafeFetcher DNS/address policy is bypassed.
    const transport = (_url: URL, _address: unknown, signal: AbortSignal, max: number) =>
      pinnedRequest(new URL("http://127.0.0.1:" + port), {address:"127.0.0.1",family:4}, signal, max);
    await failedScan(new SafeFetcher(resolvePublic, transport), /page too large|page.*exceeds.*limit|page.*size limit/i);
  } finally {
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

const dns253 = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
const dns254 = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(62)].join(".");
test("canonical DNS labels and hostnames reject overlong values", () => {
  const cases = [
    "a".repeat(64) + ".com",
    dns254,
    dns254 + ".",
    "é".repeat(60) + ".com", // canonical punycode is 66 characters before .com
    "%61".repeat(64) + ".com",
  ];
  for (const host of cases)
    assert.throws(() => parseDestination("https://" + host + "/"), UnsafeUrl, host);
});

test("253-character names and 63-character labels, root dot and public IPs still work", () => {
  for (const host of ["a".repeat(63) + ".com", dns253, dns253 + ".", "8.8.8.8", "[2606:4700:4700::1111]"])
    assert.ok(parseDestination("https://" + host + "/"));
  for (const host of ["127.0.0.1", "[::1]", "localhost."])
    assert.throws(() => parseDestination("https://" + host + "/"), UnsafeUrl);
});

test("redirects to oversized canonical DNS names are blocked before resolving the next host", async () => {
  let resolutions = 0;
  const fetcher = new SafeFetcher(async () => {
    resolutions++;
    return resolvePublic();
  }, async () => ({ status: 302, location: "https://" + dns254 + "/", text:"", contentType:"" }));
  await assert.rejects(fetcher.fetch(destination), UnsafeUrl);
  assert.equal(resolutions, 1);
});
