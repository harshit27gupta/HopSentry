import {
  randomBytes,
  randomUUID,
  createHash,
  createHmac,
  scrypt,
  timingSafeEqual,
} from "node:crypto";
import { promisify } from "node:util";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
import type { Request, Response, NextFunction } from "express";
import { HttpError } from "./store.js";
const derive = promisify(scrypt);
export const hashToken = (token: string) =>
  createHash("sha256").update(token).digest("hex");
export async function passwordHash(password: string) {
  const salt = randomBytes(16).toString("hex");
  return (
    salt + ":" + ((await derive(password, salt, 64)) as Buffer).toString("hex")
  );
}
export async function verifyPassword(password: string, stored: string) {
  const [salt, digest] = stored.split(":");
  const actual = (await derive(password, salt, 64)) as Buffer;
  return timingSafeEqual(actual, Buffer.from(digest, "hex"));
}
export type Session = { user_id: string; csrf: string; email: string };
export type AuthedRequest = Request & { session?: Session };
export class Auth {
  constructor(
    private db: Pool,
    private redis: Redis,
    private origin: string,
    private secret: string,
    private secure: boolean,
  ) {}
  originOnly = (req: Request, _res: Response, next: NextFunction) => {
    if (req.get("origin") !== this.origin)
      return next(new HttpError(403, "Invalid request origin"));
    next();
  };
  limit(
    bucket: string,
    max: number,
    seconds: number,
    identify: (req: AuthedRequest) => string = (req) => req.ip ?? "unknown",
  ) {
    return async (req: AuthedRequest, _res: Response, next: NextFunction) => {
      const key =
        "rate:" +
        bucket +
        ":" +
        createHmac("sha256", this.secret).update(identify(req)).digest("hex");
      try {
        const count = Number(
          await this.redis.eval(
            "local n=redis.call('INCR',KEYS[1]); if n==1 then redis.call('EXPIRE',KEYS[1],ARGV[1]) end; return n",
            1,
            key,
            seconds,
          ),
        );
        if (count > max) return next(new HttpError(429, "Rate limit exceeded"));
        next();
      } catch {
        next(
          new HttpError(
            503,
            "Authentication or creation temporarily unavailable",
          ),
        );
      }
    };
  }
  require = async (req: AuthedRequest, _res: Response, next: NextFunction) => {
    try {
      const token = req.cookies?.session;
      if (typeof token !== "string" || token.length !== 64)
        throw new HttpError(401, "Login required");
      const session = (
        await this.db.query<Session>(
          "SELECT s.user_id,s.csrf,u.email FROM sessions s JOIN users u ON u.id=s.user_id WHERE token_hash=$1 AND expires_at>now()",
          [hashToken(token)],
        )
      ).rows[0];
      if (!session) throw new HttpError(401, "Login required");
      req.session = session;
      next();
    } catch (e) {
      next(e);
    }
  };
  csrf = (req: AuthedRequest, _res: Response, next: NextFunction) => {
    if (
      req.get("origin") !== this.origin ||
      req.get("x-csrf-token") !== req.session?.csrf
    )
      return next(new HttpError(403, "CSRF check failed"));
    next();
  };
  async signup(email: string, password: string) {
    const id = randomUUID();
    const result = await this.db.query(
      "INSERT INTO users(id,email,password_hash) VALUES($1,$2,$3) ON CONFLICT(email) DO NOTHING RETURNING id",
      [id, email, await passwordHash(password)],
    );
    if (!result.rowCount) throw new HttpError(409, "Account already exists");
    return id;
  }
  async login(email: string, password: string) {
    const user = (
      await this.db.query<{ id: string; password_hash: string }>(
        "SELECT id,password_hash FROM users WHERE email=$1",
        [email],
      )
    ).rows[0];
    // Dummy hash to avoid skipping expensive password derivation on missing users.
    const ok = await verifyPassword(
      password,
      user?.password_hash ??
        "00000000000000000000000000000000:" + "00".repeat(64),
    );
    if (!user || !ok) throw new HttpError(401, "Invalid email or password");
    return user.id;
  }
  async session(user: string, res: Response, oldToken?: unknown) {
    if (typeof oldToken === "string")
      await this.db.query("DELETE FROM sessions WHERE token_hash=$1", [
        hashToken(oldToken),
      ]);
    const token = randomBytes(32).toString("hex"),
      csrf = randomBytes(32).toString("hex");
    await this.db.query(
      "INSERT INTO sessions(token_hash,user_id,csrf,expires_at) VALUES($1,$2,$3,now()+interval '7 days')",
      [hashToken(token), user, csrf],
    );
    res.cookie("session", token, {
      httpOnly: true,
      secure: this.secure,
      sameSite: "strict",
      path: "/",
      maxAge: 7 * 86400000,
    });
    return csrf;
  }
  async logout(token: string, res: Response) {
    await this.db.query("DELETE FROM sessions WHERE token_hash=$1", [
      hashToken(token),
    ]);
    res.clearCookie("session", {
      httpOnly: true,
      secure: this.secure,
      sameSite: "strict",
      path: "/",
    });
  }
}
