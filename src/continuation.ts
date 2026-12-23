import { createHmac, timingSafeEqual } from "node:crypto";
import type { Link } from "./store.js";

const TTL_MS = 120_000;

function signature(secret: string, link: Link, expires: number) {
  return createHmac("sha256", secret)
    .update(
      JSON.stringify([
        "preview-continuation-v1",
        link.id,
        link.code,
        link.version,
        link.revision,
        expires,
      ]),
    )
    .digest("hex");
}

export function continuationToken(secret: string, link: Link) {
  const expires = Date.now() + TTL_MS;
  return expires + "." + signature(secret, link, expires);
}

export function validContinuation(secret: string, link: Link, token: unknown) {
  if (typeof token !== "string" || !/^\d{13}\.[a-f0-9]{64}$/.test(token))
    return false;
  const [expiry, mac] = token.split(".");
  const expires = Number(expiry);
  const now = Date.now();
  if (expires <= now || expires > now + TTL_MS) return false;
  return timingSafeEqual(
    Buffer.from(mac, "hex"),
    Buffer.from(signature(secret, link, expires), "hex"),
  );
}
