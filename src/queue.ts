import { randomUUID } from "node:crypto";
import type { Redis } from "ioredis";
import type { Pool } from "pg";
import { transaction } from "./config.js";
import type { Scanner, ScanResult } from "./scanner.js";
import { finalScanFailureReason } from "./fetcher.js";

export const streams = { scans: "hopsentry:scans", clicks: "hopsentry:clicks" };
const group = "hopsentry-workers";
type Message = [string, string[]];
export type Click = {
  id: string;
  linkId: string;
  time: string;
  device: string;
  referrer: string;
};
export const CLICK_BACKLOG = 1000;
const CLICK_WINDOW_SECONDS = 60;
const CLICK_VISITOR_MAX = 60;
const fallbackWindows = new Map<string, { count: number; expires: number }>();

function allowFallback(visitor: string) {
  const now = Date.now();
  const old = fallbackWindows.get(visitor);
  if (old && old.expires > now) return ++old.count <= CLICK_VISITOR_MAX;
  // Limit both analytics work and in-process cardinality during a Redis outage.
  if (fallbackWindows.size >= 10_000) {
    for (const [key, window] of fallbackWindows) {
      if (window.expires <= now) fallbackWindows.delete(key);
    }
    if (fallbackWindows.size >= 10_000 && !fallbackWindows.has(visitor))
      return false;
  }
  fallbackWindows.set(visitor, {
    count: 1,
    expires: now + CLICK_WINDOW_SECONDS * 1000,
  });
  return true;
}

async function saveClicks(db: Pool, clicks: Click[]) {
  if (!clicks.length) return;
  await db.query(
    `INSERT INTO clicks(id,link_id,created_at,device,referrer)
    SELECT e.id,l.id,e.time,e.device,e.referrer
    FROM jsonb_to_recordset($1::jsonb) AS e(id uuid,"linkId" uuid,time timestamptz,device text,referrer text)
    JOIN links l ON l.id=e."linkId" ON CONFLICT(id) DO NOTHING`,
    [JSON.stringify(clicks)],
  );
}

export async function saveClick(db: Pool, click: Click) {
  await saveClicks(db, [click]);
}

export async function recordClick(
  db: Pool,
  redis: Redis,
  click: Click,
  visitorHash?: string,
) {
  try {
    if (!visitorHash) {
      await redis.xadd(
        streams.clicks,
        "MAXLEN",
        "=",
        CLICK_BACKLOG,
        "*",
        "data",
        JSON.stringify(click),
      );
      return;
    }
    // Rate and append are atomic. The stream is intentionally lossy at its cap:
    // analytics may drop under overload, but redirects and scan jobs must survive.
    await redis.eval(
      `local n=redis.call('INCR',KEYS[1])
      if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end
      if n>tonumber(ARGV[2]) then return 0 end
      redis.call('XADD',KEYS[2],'MAXLEN','=',ARGV[3],'*','data',ARGV[4])
      return 1`,
      2,
      "rate:clicks:" + visitorHash,
      streams.clicks,
      CLICK_WINDOW_SECONDS,
      CLICK_VISITOR_MAX,
      CLICK_BACKLOG,
      JSON.stringify(click),
    );
  } catch {
    if (visitorHash && !allowFallback(visitorHash)) return;
    try {
      await saveClick(db, click);
    } catch {
      /* counting is best effort */
    }
  }
}
export class QueueWorker {
  private readonly consumer = randomUUID();
  private readonly recoveryCursor = new Map<string, string>();
  constructor(
    private readonly db: Pool,
    private readonly redis: Redis,
    private readonly scanner: Scanner,
    private readonly maxAttempts = 3,
    private readonly reclaimMs = 60000,
  ) {}
  async init() {
    for (const stream of Object.values(streams)) {
      try {
        await this.redis.xgroup("CREATE", stream, group, "0", "MKSTREAM");
      } catch (e) {
        if (!(e instanceof Error && e.message.includes("BUSYGROUP"))) throw e;
      }
    }
  }
  // SQL is the durable outbox. A missing/duplicate stream event cannot lose a scan.
  async dispatch() {
    const jobs = (
      await this.db.query<{
        link_id: string;
        version: number;
      }>(`SELECT link_id,version FROM scan_jobs
      WHERE (state='queued' AND ready_at<=now() OR state='running' AND lease_until<=now())
      AND (last_enqueued_at IS NULL OR last_enqueued_at < now()-interval '5 seconds') ORDER BY ready_at LIMIT 50`)
    ).rows;
    for (const job of jobs) {
      await this.redis.xadd(
        streams.scans,
        "MAXLEN",
        "=",
        1000,
        "*",
        "data",
        JSON.stringify(job),
      );
      await this.db.query(
        "UPDATE scan_jobs SET last_enqueued_at=now() WHERE link_id=$1 AND version=$2",
        [job.link_id, job.version],
      );
    }
    return jobs.length;
  }
  // The stream is only a notification. Even if Redis is down or its
  // entire stream history is lost, a due SQL job can still be claimed.
  async processDue() {
    const job = (
      await this.db.query<{ link_id: string; version: number }>(`
      SELECT link_id,version FROM scan_jobs
      WHERE (state='queued' AND ready_at<=now())
         OR (state='running' AND lease_until<=now())
      ORDER BY ready_at,link_id,version LIMIT 1`)
    ).rows[0];
    if (job) await this.scan(job.link_id, job.version);
    return Boolean(job);
  }
  async scan(linkId: string, version: number) {
    const token = randomUUID();
    const claim = await transaction(this.db, async (db) => {
      const j = (
        await db.query<{
          attempts: number;
          destination: string;
          current: number;
        }>(
          `SELECT j.attempts,l.destination,l.version AS current
        FROM scan_jobs j JOIN links l ON l.id=j.link_id WHERE j.link_id=$1 AND j.version=$2
        AND (j.state='queued' AND j.ready_at<=now() OR j.state='running' AND j.lease_until<=now()) FOR UPDATE OF j`,
          [linkId, version],
        )
      ).rows[0];
      if (!j) return null;
      if (j.current !== version) {
        await db.query(
          "UPDATE scan_jobs SET state='done',lease_token=NULL,lease_until=NULL WHERE link_id=$1 AND version=$2",
          [linkId, version],
        );
        return null;
      }
      await db.query(
        "UPDATE scan_jobs SET state='running',attempts=attempts+1,lease_until=now()+interval '45 seconds',lease_token=$3 WHERE link_id=$1 AND version=$2",
        [linkId, version, token],
      );
      return { ...j, attempts: j.attempts + 1 };
    });
    if (!claim) return;
    let result: ScanResult | undefined;
    let failureReason = finalScanFailureReason(undefined);
    if (claim.attempts <= this.maxAttempts) {
      try {
        result = await this.scanner.scan(claim.destination);
      } catch (error) {
        // Keep retry semantics. Only a fixed, categorized reason can reach
        // the final stored result; raw exceptions are never logged or saved.
        failureReason = finalScanFailureReason(error);
      }
    }
    if (!result && claim.attempts >= this.maxAttempts) {
      result = {
        state: "UNKNOWN",
        score: null,
        reasons: [
          {
            source: "rule",
            detail: failureReason,
          },
        ],
        summary: "Not verified. Scan failed or timed out.",
        finalUrl: null,
      };
    }
    const old = await transaction(this.db, async (db) => {
      // Edits and deletes take the link lock first. Use the same ordering when
      // finishing because an edit now deletes superseded job rows.
      const link = await db.query(
        "SELECT 1 FROM links WHERE id=$1 FOR UPDATE",
        [linkId],
      );
      if (!link.rowCount) return null;
      // Fence the job itself; a reclaimed worker cannot write results.
      const job = (
        await db.query(
          "SELECT 1 FROM scan_jobs WHERE link_id=$1 AND version=$2 AND lease_token=$3 AND state='running' AND lease_until>now() FOR UPDATE",
          [linkId, version, token],
        )
      ).rowCount;
      if (!job) return null;
      if (!result) {
        await db.query(
          "UPDATE scan_jobs SET state='queued',ready_at=now()+make_interval(secs=>$3),lease_token=NULL,lease_until=NULL,last_enqueued_at=NULL WHERE link_id=$1 AND version=$2",
          [linkId, version, Math.min(30, 2 ** claim.attempts)],
        );
        return null;
      }
      const updated = (
        await db.query<{ id: string; old_revision: string }>(
          `UPDATE links SET state=$3,risk_score=$4,reasons=$5::jsonb,summary=$6,final_url=$7,scanned_at=now(),revision=revision+1
        WHERE id=$1 AND version=$2 RETURNING id,(revision-1)::text AS old_revision`,
          [
            linkId,
            version,
            result.state,
            result.score,
            JSON.stringify(result.reasons),
            result.summary,
            result.finalUrl,
          ],
        )
      ).rows[0];
      await db.query(
        "UPDATE scan_jobs SET state='done',lease_token=NULL,lease_until=NULL WHERE link_id=$1 AND version=$2",
        [linkId, version],
      );
      return updated;
    });
    if (old) {
      try {
        await this.redis.del("link:" + old.id + ":" + old.old_revision);
      } catch {
        /* revision fencing */
      }
    }
  }
  private async receive(stream: string): Promise<Message[]> {
    const batchSize = stream === streams.clicks ? 100 : 20;
    const recovered = (await this.redis.xautoclaim(
      stream,
      group,
      this.consumer,
      this.reclaimMs,
      this.recoveryCursor.get(stream) ?? "0-0",
      "COUNT",
      batchSize,
    )) as unknown as [string, Message[], string[]];
    this.recoveryCursor.set(stream, recovered[0]);
    if (recovered[1].length) return recovered[1];
    const fresh = (await this.redis.xreadgroup(
      "GROUP",
      group,
      this.consumer,
      "COUNT",
      batchSize,
      "STREAMS",
      stream,
      ">",
    )) as unknown as [string, Message[]][] | null;
    return fresh?.[0]?.[1] ?? [];
  }
  async consume(stream: string) {
    const messages = await this.receive(stream);
    if (stream === streams.clicks && messages.length) {
      const clicks = messages.map(
        ([, fields]) => JSON.parse(fields[fields.indexOf("data") + 1]) as Click,
      );
      await saveClicks(this.db, clicks);
      const ids = messages.map(([id]) => id);
      // ACK only after the transaction succeeds; duplicate delivery is safe.
      await this.redis.xack(stream, group, ...ids);
      await this.redis.xdel(stream, ...ids);
    } else {
      for (const [id, fields] of messages) {
        const data = JSON.parse(fields[fields.indexOf("data") + 1]);
        await this.scan(data.link_id, data.version);
        await this.redis.xack(stream, group, id);
        await this.redis.xdel(stream, id);
      }
    }
    return messages.length;
  }
}
