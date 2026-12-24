import { randomInt, randomUUID } from "node:crypto";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
import { transaction } from "./config.js";
import { parseDestination } from "./fetcher.js";
import type { State, ScanResult } from "./scanner.js";

const alphabet =
  "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
export const randomCode = () =>
  Array.from({ length: 7 }, () => alphabet[randomInt(62)]).join("");
const reserved = new Set([
  "api",
  "login",
  "signup",
  "logout",
  "p",
  "go",
  "assets",
  "dashboard",
  "health",
  "favicon.ico",
  "robots.txt",
  "index.html",
  "admin",
  "settings",
]);
export const validCode = (s: string) =>
  /^[a-zA-Z0-9_-]{3,40}$/.test(s) && !reserved.has(s.toLowerCase());
export class HttpError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}
export type Link = {
  id: string;
  owner_id: string;
  code: string;
  destination: string;
  enabled: boolean;
  version: number;
  revision: string;
  state: State;
  risk_score: number | null;
  reasons: ScanResult["reasons"];
  summary: string | null;
  final_url: string | null;
  scanned_at: Date | null;
  created_at: Date;
  updated_at: Date;
};

export class LinkStore {
  constructor(
    readonly db: Pool,
    readonly redis: Redis,
    private readonly generate = randomCode,
  ) {}
  async create(
    owner: string,
    destination: string,
    custom?: string,
  ): Promise<Link> {
    destination = parseDestination(destination).href;
    if (custom && !validCode(custom))
      throw new HttpError(400, "Invalid or reserved code");
    for (let i = 0; i < 10; i++) {
      const code = custom ?? this.generate();
      if (!validCode(code)) continue;
      const result = await transaction(this.db, async (db) => {
        // Serialize quota checks for this owner even across app instances.
        await db.query("SELECT id FROM users WHERE id=$1 FOR UPDATE", [owner]);
        const count = await db.query<{ n: number }>(
          "SELECT count(*)::int AS n FROM links WHERE owner_id=$1",
          [owner],
        );
        if (count.rows[0].n >= 100)
          throw new HttpError(409, "Link quota reached (100)");
        const r = await db.query<Link>(
          "INSERT INTO links(id,owner_id,code,destination) VALUES($1,$2,$3,$4) ON CONFLICT(code) DO NOTHING RETURNING *",
          [randomUUID(), owner, code, destination],
        );
        const link = r.rows[0];
        if (link)
          await db.query(
            "INSERT INTO scan_jobs(link_id,version) VALUES($1,$2)",
            [link.id, link.version],
          );
        return link;
      });
      if (result) return result;
      if (custom) throw new HttpError(409, "Short code already taken");
    }
    throw new HttpError(503, "Could not allocate a code");
  }
  async list(owner: string) {
    return (
      await this.db.query<Link>(
        "SELECT * FROM links WHERE owner_id=$1 ORDER BY created_at DESC,id DESC",
        [owner],
      )
    ).rows;
  }
  async get(owner: string, id: string) {
    const link = (
      await this.db.query<Link>(
        "SELECT * FROM links WHERE id=$1 AND owner_id=$2",
        [id, owner],
      )
    ).rows[0];
    if (!link) throw new HttpError(404, "Link not found");
    return link;
  }
  async update(
    owner: string,
    id: string,
    patch: { destination?: string; enabled?: boolean },
  ) {
    const url =
      patch.destination === undefined
        ? undefined
        : parseDestination(patch.destination).href;
    const result = await transaction(this.db, async (db) => {
      const old = (
        await db.query<Link>(
          "SELECT * FROM links WHERE id=$1 AND owner_id=$2 FOR UPDATE",
          [id, owner],
        )
      ).rows[0];
      if (!old) throw new HttpError(404, "Link not found");
      const changed = url !== undefined && url !== old.destination;
      const link = (
        await db.query<Link>(
          `
        UPDATE links SET destination=$2,enabled=$3,revision=revision+1,updated_at=now(),
        version=version+CASE WHEN $4 THEN 1 ELSE 0 END,
        state=CASE WHEN $4 THEN 'PENDING' ELSE state END,
        risk_score=CASE WHEN $4 THEN NULL ELSE risk_score END,
        reasons=CASE WHEN $4 THEN '[]'::jsonb ELSE reasons END,
        summary=CASE WHEN $4 THEN NULL ELSE summary END,
        final_url=CASE WHEN $4 THEN NULL ELSE final_url END,
        scanned_at=CASE WHEN $4 THEN NULL ELSE scanned_at END
        WHERE id=$1 RETURNING *`,
          [id, url ?? old.destination, patch.enabled ?? old.enabled, changed],
        )
      ).rows[0];
      if (changed) {
        // A running older worker cannot finish once its fenced job row is removed.
        await db.query(
          "DELETE FROM scan_jobs WHERE link_id=$1 AND version<>$2",
          [id, link.version],
        );
        await db.query("INSERT INTO scan_jobs(link_id,version) VALUES($1,$2)", [
          id,
          link.version,
        ]);
      }
      return { old, link };
    });
    await this.invalidate(result.old);
    return result.link;
  }
  async remove(owner: string, id: string) {
    const old = (
      await this.db.query<Link>(
        "DELETE FROM links WHERE id=$1 AND owner_id=$2 RETURNING *",
        [id, owner],
      )
    ).rows[0];
    if (!old) throw new HttpError(404, "Link not found");
    await this.invalidate(old);
  }
  async invalidate(link: Pick<Link, "id" | "revision">) {
    try {
      await this.redis.del("link:" + link.id + ":" + link.revision);
    } catch {
      /* revision fence protects stale cache */
    }
  }
  async lookup(code: string): Promise<Link | null> {
    // PostgreSQL is authoritative for every public request. Only immutable,
    // revision-keyed snapshots can be served from Redis.
    const meta = (
      await this.db.query<Pick<Link, "id" | "revision" | "enabled">>(
        "SELECT id,revision,enabled FROM links WHERE code=$1",
        [code],
      )
    ).rows[0];
    if (!meta?.enabled) return null;
    const key = "link:" + meta.id + ":" + meta.revision;
    try {
      const cached = await this.redis.get(key);
      if (cached) {
        const link = JSON.parse(cached) as Link;
        if (
          link.id === meta.id &&
          link.revision === meta.revision &&
          link.enabled &&
          link.code === code
        )
          return link;
      }
    } catch {
      /* database fallback */
    }
    const link =
      (
        await this.db.query<Link>(
          "SELECT * FROM links WHERE id=$1 AND enabled",
          [meta.id],
        )
      ).rows[0] ?? null;
    if (link) {
      try {
        await this.redis.set(
          "link:" + link.id + ":" + link.revision,
          JSON.stringify(link),
          "EX",
          30,
        );
      } catch {
        /* optional cache */
      }
    }
    return link;
  }
  async analytics(owner: string, id: string) {
    await this.get(owner, id);
    // Recheck ownership in every aggregate, including concurrent delete.
    const day = await this.db.query(
      "SELECT to_char(clicks.created_at AT TIME ZONE 'UTC','YYYY-MM-DD') AS day,count(*)::int AS count FROM clicks JOIN links ON links.id=clicks.link_id WHERE links.id=$1 AND links.owner_id=$2 GROUP BY day ORDER BY day",
      [id, owner],
    );
    const devices = await this.db.query(
      "SELECT device AS label,count(*)::int AS count FROM clicks JOIN links ON links.id=clicks.link_id WHERE links.id=$1 AND links.owner_id=$2 GROUP BY device ORDER BY count DESC",
      [id, owner],
    );
    const referrals = await this.db.query(
      "SELECT referrer AS label,count(*)::int AS count FROM clicks JOIN links ON links.id=clicks.link_id WHERE links.id=$1 AND links.owner_id=$2 GROUP BY referrer ORDER BY count DESC",
      [id, owner],
    );
    return { days: day.rows, devices: devices.rows, referrers: referrals.rows };
  }
}
