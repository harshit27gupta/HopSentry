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
import { type AI } from "./scanner.js";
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
  app.get("/api/config", (_req, res) =>
    res.json({ demo: deps.demo, fakeAI: deps.fakeAI }),
  );
  app.get("/health", async (_req, res) => {
    await db.query("SELECT 1");
    res.json({ status: "ok" });
  });
  app.post(
    "/api/signup",
    auth.originOnly,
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
  app.post(
    "/api/login",
    auth.originOnly,
    auth.limit("login", 10, 900),
    auth.limit("loginaccount", 10, 900, (req) =>
      typeof req.body?.email === "string"
        ? req.body.email.trim().toLowerCase().slice(0, 254)
        : "invalid",
    ),
    async (req, res) => {
      const { email, password } = credentials.parse(req.body);
      const user = await auth.login(email, password);
      res.json({
        email,
        csrf: await auth.session(user, res, req.cookies.session),
      });
    },
  );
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
      res
        .status(201)
        .json(
          await store.create(req.session!.user_id, data.destination, data.code),
        );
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
      const code = await ai.suggest(parseDestination(destination).hostname);
      if (!validCode(code))
        throw new HttpError(
          422,
          "AI suggested an invalid code; choose your own",
        );
      res.json({ code });
    },
  );
  app.patch(
    "/api/links/:id",
    auth.require,
    auth.csrf,
    auth.limit("edituser", 20, 60, (req) => req.session!.user_id),
    async (req: AuthedRequest, res) =>
      res.json(
        await store.update(
          req.session!.user_id,
          uuid.parse(req.params.id),
          patchLink.parse(req.body),
        ),
      ),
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
    res.redirect(302, l.destination);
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
      if (
        req.get("sec-fetch-site") !== "same-origin" ||
        req.get("origin") !== deps.origin ||
        !validContinuation(deps.rateKey, l, req.body?.token)
      )
        return res.redirect(302, "/p/" + encodeURIComponent(l.code));
      await outbound(req, res, l);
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
    app.get("/p/:code", async (req, res) => {
      const link = await store.lookup(req.params.code);
      // A same-origin form must send its Origin header. Do not expose the
      // preview URL to the external destination. Chromium also applies
      // form-action to redirects, so allow only this preview's validated
      // destination origin in addition to self, never arbitrary hosts.
      res.set("Referrer-Policy", "same-origin");
      if (link && link.state !== "BLOCKED") {
        const target = parseDestination(link.destination).origin;
        const policy = String(res.getHeader("Content-Security-Policy") ?? "");
        res.set(
          "Content-Security-Policy",
          policy.replace(
            /form-action 'self'(?=;|$)/,
            "form-action 'self' " + target,
          ),
        );
      }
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
      if (
        err instanceof UnsafeUrl ||
        err instanceof z.ZodError ||
        err instanceof SyntaxError
      )
        return res
          .status(400)
          .json({ error: "Invalid request or destination" });
      res.status(500).json({ error: "Internal error" });
    },
  );
  return { app, store };
}
