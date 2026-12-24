import express from "express";
import cookieParser from "cookie-parser";
import helmet from "helmet";
import { z } from "zod";
import { createHmac, randomUUID } from "node:crypto";
import { isIP } from "node:net";
import path from "node:path";
import type { Pool } from "pg";
import type { Redis } from "ioredis";
import { Auth, type AuthedRequest } from "./auth.js";
import { HttpError, LinkStore, validCode, type Link } from "./store.js";
import { parseDestination, UnsafeUrl } from "./fetcher.js";
import { recordClick } from "./queue.js";
import { bounded } from "./config.js";
import { GeminiRequestError, type AI } from "./scanner.js";
import { continuationToken, validContinuation } from "./continuation.js";

const credentials = z
  .object({
    email: z
      .email()
      .max(254)
      .transform((v) => v.toLowerCase()),
    password: z.string().min(10).max(128),
  })
  .strict();
const createLink = z
  .object({
    destination: z.string().min(1).max(2048),
    code: z.string().min(3).max(40).optional(),
  })
  .strict();
const patchLink = z
  .object({
    destination: z.string().min(1).max(2048).optional(),
    enabled: z.boolean().optional(),
  })
  .strict()
  .refine((v) => Object.keys(v).length > 0);
const uuid = z.uuid();
function publicView(link: Link) {
  return {
    code: link.code,
    destination: link.destination,
    version: link.version,
    state: link.state,
    risk_score: link.risk_score,
    reasons: link.reasons,
    summary: link.summary,
    final_url: link.final_url,
    scanned_at: link.scanned_at,
  };
}
// Reserve time for the fallback; a second provider attempt shares this deadline.
async function suggestCode(
  ai: AI,
  host: string,
): Promise<{ code: string; source?: "fallback" }> {
  const deadline = performance.now() + 9500;
  for (let attempt = 0; attempt < 2; attempt++) {
    const remaining = Math.floor(deadline - performance.now());
    if (remaining <= 0) break;
    const timeout = Math.min(4500, remaining);
    const signal = AbortSignal.timeout(timeout);
    try {
      const code = await bounded(
        Promise.resolve().then(() => ai.suggest(host, signal)),
        timeout,
      );
      if (validCode(code)) return { code };
      console.warn("AI suggestion failed", { type: "invalid-code" });
    } catch (err) {
      let type = "provider-error";
      if (signal.aborted) type = "timeout";
      else if (err instanceof GeminiRequestError) type = err.kind;
      else if (err instanceof z.ZodError) type = "invalid-code";
      else if (err instanceof SyntaxError) type = "invalid-json";
      console.warn("AI suggestion failed", {
        type,
        ...(err instanceof GeminiRequestError && err.status !== undefined
          ? { status: err.status }
          : {}),
      });
    }
  }
  const stem =
    host
      .split(".")[0]
      .replace(/[^a-z0-9]/gi, "")
      .toLowerCase()
      .slice(0, 20) || "link";
  return { code: stem + "-link", source: "fallback" };
}

export function createApp(deps: {
  db: Pool;
  redis: Redis;
  ai: AI;
  origin: string;
  rateKey: string;
  secure: boolean;
  demo: boolean;
  fakeAI: boolean;
  generateCode?: () => string;
  webDir?: string;
  trustedProxyCidrs?: string[];
  signupEnabled?: boolean;
  wakeScanWorker?: () => void;
}) {
  const { db, redis, ai } = deps;
  const app = express();
  app.disable("x-powered-by");
  // No forwarded addresses are trusted unless the operator identifies the actual proxy peers.
  if (deps.trustedProxyCidrs?.length)
    app.set("trust proxy", deps.trustedProxyCidrs);
  app.use(
    helmet({
      crossOriginEmbedderPolicy: false,
      contentSecurityPolicy: {
        directives: {
          defaultSrc: ["'self'"],
          scriptSrc: ["'self'"],
          styleSrc: ["'self'"],
          imgSrc: ["'self'", "data:"],
          connectSrc: ["'self'"],
          upgradeInsecureRequests: null,
        },
      },
    }),
  );
  app.use(express.json({ limit: "16kb" }), cookieParser());
  app.use((_req, res, next) => {
    res.set("Cache-Control", "no-store");
    next();
  });
  const auth = new Auth(db, redis, deps.origin, deps.rateKey, deps.secure);
  const store = new LinkStore(db, redis, deps.generateCode);
  app.param("code", (_req, _res, next, code: string) => {
    if (code.includes("\0")) return next(new HttpError(404, "Link not found"));
    next();
  });
  app.get("/api/config", (_req, res) =>
    res.json({ demo: deps.demo, fakeAI: deps.fakeAI }),
  );
  // External uptime checks can use this without touching the database or Redis.
  app.get("/api/live", (_req, res) => res.json({ status: "ok" }));
  app.get("/health", async (_req, res) => {
    await db.query("SELECT 1");
    res.json({ status: "ok" });
  });
  app.post(
    "/api/signup",
    auth.originOnly,
    (_req, _res, next) => {
      if (deps.signupEnabled === false)
        return next(new HttpError(403, "Signups are currently disabled"));
      next();
    },
    auth.limit("signup", 10, 900),
    async (req, res) => {
      const { email, password } = credentials.parse(req.body);
      const user = await auth.signup(email, password);
      res.status(201).json({
        email,
        csrf: await auth.session(user, res, req.cookies.session),
      });
    },
  );
  app.post("/api/login", auth.originOnly, async (req, res) => {
    const { email, password } = credentials.parse(req.body);
    const user = await auth.loginWithLimits(
      email,
      password,
      req.ip ?? "unknown",
    );
    res.json({
      email,
      csrf: await auth.session(user, res, req.cookies.session),
    });
  });
  app.get("/api/me", auth.require, (req: AuthedRequest, res) =>
    res.json({ email: req.session!.email, csrf: req.session!.csrf }),
  );
  app.post("/api/logout", auth.require, auth.csrf, async (req, res) => {
    await auth.logout(req.cookies.session, res);
    res.sendStatus(204);
  });
  app.get("/api/links", auth.require, async (req: AuthedRequest, res) =>
    res.json(await store.list(req.session!.user_id)),
  );
  app.post(
    "/api/links",
    auth.require,
    auth.csrf,
    auth.limit("create", 40, 60),
    auth.limit("createuser", 40, 60, (req) => req.session!.user_id),
    async (req: AuthedRequest, res) => {
      const data = createLink.parse(req.body);
      const link = await store.create(
        req.session!.user_id,
        data.destination,
        data.code,
      );
      deps.wakeScanWorker?.();
      res.status(201).json(link);
    },
  );
  app.post(
    "/api/suggest",
    auth.require,
    auth.csrf,
    auth.limit("suggest", 10, 60),
    async (req, res) => {
      const { destination } = z
        .object({ destination: z.string() })
        .strict()
        .parse(req.body);
      const hostname = parseDestination(destination).hostname;
      res.json(await suggestCode(ai, hostname));
    },
  );
  app.patch(
    "/api/links/:id",
    auth.require,
    auth.csrf,
    auth.limit("edituser", 20, 60, (req) => req.session!.user_id),
    async (req: AuthedRequest, res) => {
      const link = await store.update(
        req.session!.user_id,
        uuid.parse(req.params.id),
        patchLink.parse(req.body),
      );
      deps.wakeScanWorker?.();
      res.json(link);
    },
  );
  app.delete(
    "/api/links/:id",
    auth.require,
    auth.csrf,
    async (req: AuthedRequest, res) => {
      await store.remove(req.session!.user_id, uuid.parse(req.params.id));
      res.sendStatus(204);
    },
  );
  app.get(
    "/api/links/:id/analytics",
    auth.require,
    async (req: AuthedRequest, res) =>
      res.json(
        await store.analytics(req.session!.user_id, uuid.parse(req.params.id)),
      ),
  );
  app.get("/api/preview/:code", async (req, res) => {
    const l = await store.lookup(req.params.code);
    if (!l) throw new HttpError(404, "Link not found");
    res.json({
      ...publicView(l),
      continue_token:
        l.state === "BLOCKED" ? null : continuationToken(deps.rateKey, l),
    });
  });
  async function outbound(
    req: express.Request,
    res: express.Response,
    l: Link,
    json = false,
  ) {
    let referrer = "direct";
    try {
      const url = new URL(req.get("referer") ?? "");
      if (
        ["http:", "https:"].includes(url.protocol) &&
        !isIP(url.hostname.replace(/^\[|\]$/g, ""))
      )
        referrer = url.hostname.slice(0, 253);
    } catch {}
    const ua = req.get("user-agent") ?? "";
    const device = /ipad|tablet/i.test(ua)
      ? "tablet"
      : /mobile|android|iphone/i.test(ua)
        ? "mobile"
        : ua
          ? "desktop"
          : "unknown";
    // Browser navigation is not a server fetch. Count actual outbound navigation only.
    if (req.method === "GET" || req.method === "POST") {
      try {
        await bounded(
          recordClick(
            db,
            redis,
            {
              id: randomUUID(),
              linkId: l.id,
              time: new Date().toISOString(),
              device,
              referrer,
            },
            createHmac("sha256", deps.rateKey)
              .update(req.ip ?? "unknown")
              .digest("hex"),
          ),
          1200,
        );
      } catch {
        /* redirect must survive analytics failures */
      }
    }
    if (json) res.json({ destination: l.destination });
    else res.redirect(302, l.destination);
  }
  // A shared GET can never bypass the interstitial.
  app.get("/go/:code", async (req, res) => {
    const l = await store.lookup(req.params.code);
    if (!l) throw new HttpError(404, "Link not found");
    if (l.state === "BLOCKED")
      throw new HttpError(403, "Blocked link cannot be opened");
    res.redirect(302, "/p/" + encodeURIComponent(l.code));
  });
  app.post(
    "/go/:code",
    express.urlencoded({ extended: false, limit: "2kb" }),
    async (req, res) => {
      const l = await store.lookup(req.params.code);
      if (!l) throw new HttpError(404, "Link not found");
      if (l.state === "BLOCKED")
        throw new HttpError(403, "Blocked link cannot be opened");
      // JSON navigation avoids form-action restrictions on downstream
      // redirects while preserving every server-side continuation check.
      const json =
        req
          .get("accept")
          ?.split(",")
          .some((value) => value.trim() === "application/json") ?? false;
      if (
        req.get("sec-fetch-site") !== "same-origin" ||
        req.get("origin") !== deps.origin ||
        !validContinuation(deps.rateKey, l, req.body?.token)
      ) {
        if (json)
          throw new HttpError(
            409,
            "Preview changed or expired. Review the current warning before continuing.",
          );
        return res.redirect(302, "/p/" + encodeURIComponent(l.code));
      }
      await outbound(req, res, l, json);
    },
  );
  if (deps.webDir) {
    const root = path.resolve(deps.webDir);
    app.use(
      "/assets",
      express.static(path.join(root, "assets"), {
        immutable: true,
        maxAge: "1y",
      }),
    );
    for (const route of ["/", "/login", "/signup", "/dashboard"])
      app.get(route, (_req, res) =>
        res.sendFile(path.join(root, "index.html")),
      );
    app.get("/p/:code", (_req, res) => {
      // Keep Helmet's form-action 'self'. The UI performs a same-origin
      // authorized POST, then initiates ordinary top-level navigation.
      res.set("Referrer-Policy", "same-origin");
      res.sendFile(path.join(root, "index.html"));
    });
  }
  app.get("/:code", async (req, res) => {
    const l = await store.lookup(req.params.code);
    if (!l) throw new HttpError(404, "Link not found");
    if (l.state !== "SAFE")
      return res.redirect(302, "/p/" + encodeURIComponent(l.code));
    await outbound(req, res, l);
  });
  app.use((_req, res) => res.status(404).json({ error: "Not found" }));
  app.use(
    (
      err: unknown,
      _req: express.Request,
      res: express.Response,
      _next: express.NextFunction,
    ) => {
      if (err instanceof HttpError)
        return res.status(err.status).json({ error: err.message });
      // Only recognized body-parser errors are mapped; never emit their raw messages.
      const type =
        typeof err === "object" && err !== null && "type" in err
          ? err.type
          : undefined;
      if (type === "entity.too.large")
        return res.status(413).json({ error: "Request body too large" });
      if (type === "charset.unsupported" || type === "encoding.unsupported")
        return res.status(415).json({ error: "Unsupported request encoding" });
      if (
        err instanceof UnsafeUrl ||
        err instanceof z.ZodError ||
        err instanceof SyntaxError ||
        err instanceof URIError
      )
        return res
          .status(400)
          .json({ error: "Invalid request or destination" });
      res.status(500).json({ error: "Internal error" });
    },
  );
  return { app, store };
}
