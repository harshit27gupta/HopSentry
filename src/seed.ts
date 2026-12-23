import { makePool, makeRedis, migrate } from "./config.js";
import { passwordHash } from "./auth.js";
import { LinkStore } from "./store.js";
import { randomUUID } from "node:crypto";

if (
  process.env.DEMO_MODE !== "true" ||
  !process.env.DATABASE_URL ||
  !process.env.DEMO_EMAIL ||
  !process.env.DEMO_PASSWORD ||
  process.env.DEMO_PASSWORD.length < 10
)
  throw new Error(
    "Set DEMO_MODE=true, DATABASE_URL, DEMO_EMAIL and DEMO_PASSWORD (10+ chars)",
  );
const db = makePool(process.env.DATABASE_URL);
const redis = makeRedis(process.env.REDIS_URL ?? "redis://localhost:6379");
redis.on("error", () => {});
try {
  await migrate(db);
  const email = process.env.DEMO_EMAIL.toLowerCase();
  const user = (
    await db.query(
      "INSERT INTO users(id,email,password_hash) VALUES($1,$2,$3) ON CONFLICT(email) DO NOTHING RETURNING id",
      [randomUUID(), email, await passwordHash(process.env.DEMO_PASSWORD)],
    )
  ).rows[0];
  if (!user)
    throw new Error(
      "Demo account already exists; use a fresh demo database or sign in.",
    );
  const store = new LinkStore(db, redis);
  await store.create(user.id, "https://example.com/");
  await store.create(user.id, "https://paypal-account.example.invalid/");
  console.log(
    "Created demo account and two queued fixture links. Sign in to inspect them.",
  );
} finally {
  redis.disconnect();
  await db.end();
}
