import { useEffect, useRef, useState, type FormEvent } from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";

type State = "SAFE" | "PENDING" | "UNKNOWN" | "SUSPICIOUS" | "BLOCKED";
type Link = {
  id: string;
  code: string;
  destination: string;
  enabled: boolean;
  version: number;
  continue_token?: string | null;
  state: State;
  risk_score: number | null;
  reasons: { source: string; detail: string }[];
  summary: string | null;
  final_url: string | null;
  scanned_at: string | null;
};
type Session = { email: string; csrf: string };
type Config = { demo: boolean; fakeAI: boolean };
type Analytics = {
  days: { day: string; count: number }[];
  devices: { label: string; count: number }[];
  referrers: { label: string; count: number }[];
};
async function api<T>(
  route: string,
  method = "GET",
  data?: unknown,
  csrf?: string,
): Promise<T> {
  const res = await fetch("/api" + route, {
    method,
    headers: {
      ...(data !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
    },
    body: data !== undefined ? JSON.stringify(data) : undefined,
  });
  if (!res.ok) {
    const body = await res.json().catch(() => ({ error: "Request failed" }));
    throw new Error(body.error ?? "Request failed");
  }
  return res.status === 204 ? (undefined as T) : res.json();
}
function Badge({ state }: { state: State }) {
  const color = {
    SAFE: "bg-emerald-950 text-emerald-300 border-emerald-800",
    PENDING: "bg-blue-950 text-blue-300 border-blue-800",
    UNKNOWN: "bg-slate-800 text-slate-300 border-slate-600",
    SUSPICIOUS: "bg-amber-950 text-amber-300 border-amber-700",
    BLOCKED: "bg-rose-950 text-rose-300 border-rose-800",
  }[state];
  return (
    <span
      className={"border rounded-full px-3 py-1 text-xs font-semibold " + color}
    >
      {state}
    </span>
  );
}
function Shell({
  children,
  config,
  session,
  onLogout,
}: {
  children: React.ReactNode;
  config: Config | null;
  session?: Session | null;
  onLogout?: () => void;
}) {
  return (
    <>
      <header className="border-b border-slate-800">
        <div className="max-w-6xl mx-auto flex justify-between items-center gap-4 py-4 px-5">
          <a href="/" className="flex items-center gap-3 font-bold text-white">
            <span className="bg-emerald-400 text-slate-950 px-3 py-2 rounded-xl text-xl">
              ↗
            </span>
            <span>
              HopSentry
              <span className="block text-xs font-normal text-slate-400">
                Verify before you visit
              </span>
            </span>
          </a>
          {session && (
            <div className="flex items-center gap-3">
              <span className="hidden sm:block text-sm text-slate-400">
                {session.email}
              </span>
              <button className="secondary" onClick={onLogout}>
                Log out
              </button>
            </div>
          )}
        </div>
      </header>
      {config && (config.demo || config.fakeAI) && (
        <div className="bg-amber-950 text-amber-200 border-b border-amber-800 text-sm p-3 text-center">
          {config.demo
            ? "DEMO MODE · simulated pages only. "
            : "Fake AI mode. "}
          No live AI assessment in this mode.
        </div>
      )}
      <main className="max-w-6xl mx-auto p-5 md:p-8">{children}</main>
      <footer className="max-w-6xl mx-auto px-8 pb-6 text-xs text-slate-500">
        Safety verdicts are advisory, not guarantees. Never enter credentials on
        an unfamiliar site.
      </footer>
    </>
  );
}
function Preview({ code, config }: { code: string; config: Config | null }) {
  const [link, setLink] = useState<Link | null>(null),
    [error, setError] = useState("");
  const [continuing, setContinuing] = useState(false);
  const [continueError, setContinueError] = useState("");
  const continuationInFlight = useRef(false);
  const resetTimer = useRef<number | null>(null);
  useEffect(() => {
    let active = true;
    const refresh = () =>
      api<Link>("/preview/" + encodeURIComponent(code))
        .then((l) => {
          if (active) {
            setLink(l);
            setError("");
          }
        })
        .catch((e) => {
          if (active) {
            setLink(null);
            setError(e.message);
          }
        });
    void refresh();
    const timer = setInterval(refresh, 3000);
    return () => {
      active = false;
      clearInterval(timer);
      if (resetTimer.current !== null) window.clearTimeout(resetTimer.current);
    };
  }, [code]);
  async function continueToDestination(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (
      !link?.continue_token ||
      link.state === "BLOCKED" ||
      continuationInFlight.current
    ) return;
    continuationInFlight.current = true;
    setContinuing(true);
    setContinueError("");
    try {
      const response = await fetch("/go/" + encodeURIComponent(link.code), {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
        },
        body: JSON.stringify({ token: link.continue_token }),
        redirect: "error",
        cache: "no-store",
      });
      const data = await response.json();
      if (!response.ok || typeof data.destination !== "string")
        throw new Error(
          data.error ?? "Could not continue. Review the latest warning.",
        );
      const target = new URL(data.destination);
      if (!["http:", "https:"].includes(target.protocol))
        throw new Error("Invalid destination");
      window.location.assign(target.href);
      // A 204 or attachment download leaves the current page mounted.
      resetTimer.current = window.setTimeout(() => {
        resetTimer.current = null;
        continuationInFlight.current = false;
        setContinuing(false);
      }, 5000);
    } catch (e) {
      continuationInFlight.current = false;
      setContinueError(e instanceof Error ? e.message : "Could not continue.");
      setContinuing(false);
    }
  }

  return (
    <Shell config={config}>
      <div className="max-w-2xl mx-auto card p-8">
        {error ? (
          <p role="alert" className="text-rose-300">
            {error}
          </p>
        ) : !link ? (
          <p>Loading verification…</p>
        ) : (
          <>
            <div className="flex justify-between items-center mb-5">
              <span className="text-xs uppercase tracking-widest text-slate-400">
                Destination inspection
              </span>
              <Badge state={link.state} />
            </div>
            <h1 className="text-3xl font-bold mb-3">
              {
                {
                  SAFE: "No known warning indicators",
                  PENDING: "This link is not verified yet",
                  UNKNOWN: "Verification inconclusive",
                  SUSPICIOUS: "Proceed with caution",
                  BLOCKED: "Navigation blocked",
                }[link.state]
              }
            </h1>
            <p className="text-slate-400 text-sm">Original destination</p>
            <p className="break-all font-mono bg-slate-950 rounded-lg p-3 my-2">
              {link.destination}
            </p>
            {link.final_url && link.final_url !== link.destination && (
              <p className="break-all text-sm text-slate-300">
                Final scanned location: {link.final_url}
              </p>
            )}
            <p className="mt-5 text-slate-300">
              {link.summary ?? "Background verification is not complete."}
            </p>
            <p className="text-sm mt-2 text-slate-400">
              Risk score: {link.risk_score ?? "Not available"}
            </p>
            <p className="text-xs text-slate-400 mt-2">
              Last scanned:{" "}
              {link.scanned_at
                ? new Date(link.scanned_at).toLocaleString()
                : "Not yet scanned"}
            </p>
            <ul className="space-y-2 my-5">
              {link.reasons.map((reason, i) => (
                <li
                  key={i}
                  className="border-l-2 border-slate-600 pl-3 text-sm"
                >
                  <span className="text-xs font-bold uppercase text-slate-400 mr-2">
                    {reason.source}
                  </span>
                  {reason.detail}
                </li>
              ))}
            </ul>
            <div className="flex flex-wrap gap-3">
              {link.state !== "BLOCKED" && link.continue_token && (
                <form
                  method="post"
                  action={"/go/" + encodeURIComponent(link.code)}
                  onSubmit={continueToDestination}
                >
                  <input
                    type="hidden"
                    name="token"
                    value={link.continue_token}
                  />
                  <button
                    type="submit"
                    disabled={continuing}
                    className="primary rounded-lg px-4 py-3 font-semibold"
                  >
                    {continuing ? "Continuing…" : "Continue to destination ↗"}
                  </button>
                </form>
              )}
              <a className="secondary rounded-lg px-4 py-3" href="/">
                Leave this page
              </a>
            </div>
            {continueError && (
              <p role="alert" className="mt-3 text-rose-300">
                {continueError}
              </p>
            )}
          </>
        )}
      </div>
    </Shell>
  );
}
function Login({
  config,
  onSession,
}: {
  config: Config | null;
  onSession: (s: Session) => void;
}) {
  const [signup, setSignup] = useState(location.pathname === "/signup"),
    [email, setEmail] = useState(""),
    [password, setPassword] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSession(
        await api<Session>(signup ? "/signup" : "/login", "POST", {
          email,
          password,
        }),
      );
      history.replaceState({}, "", "/dashboard");
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Shell config={config}>
      <div className="grid md:grid-cols-2 gap-12 items-center py-12">
        <section>
          <div className="text-emerald-400 text-sm tracking-widest uppercase font-semibold mb-4">
            Security-first URL shortening
          </div>
          <h1 className="text-5xl md:text-6xl font-bold leading-tight">
            Short links.
            <br />
            <span className="text-emerald-400">Clear destinations.</span>
          </h1>
          <p className="mt-6 text-lg text-slate-400">
            Shorten and inspect links before sharing them. See transparent rule
            and AI reasons, plus privacy-conscious click analytics.
          </p>
          <div className="card mt-7">
            <p className="text-sm">
              ✓ Background scanning &nbsp; ✓ Destination previews &nbsp; ✓
              Version-fenced edits
            </p>
          </div>
        </section>
        <form onSubmit={submit} className="card space-y-4">
          <h2 className="text-2xl font-bold">
            {signup ? "Create your account" : "Welcome back"}
          </h2>
          <div>
            <label htmlFor="email">Email address</label>
            <input
              id="email"
              type="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              required
              autoComplete="email"
            />
          </div>
          <div>
            <label htmlFor="password">Password (at least 10 characters)</label>
            <input
              id="password"
              type="password"
              minLength={10}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              autoComplete={signup ? "new-password" : "current-password"}
            />
          </div>
          {error && (
            <p role="alert" className="text-rose-300 text-sm">
              {error}
            </p>
          )}
          <button disabled={busy} className="primary w-full">
            {busy ? "Please wait…" : signup ? "Sign up" : "Log in"}
          </button>
          <button
            className="secondary w-full"
            type="button"
            onClick={() => setSignup(!signup)}
          >
            {signup ? "Already registered? Log in" : "New here? Sign up"}
          </button>
        </form>
      </div>
    </Shell>
  );
}
function AnalyticsPanel({ analytics }: { analytics: Analytics | null }) {
  if (!analytics) return null;
  const total = analytics.days.reduce((n, d) => n + d.count, 0);
  return (
    <section className="grid md:grid-cols-3 gap-4 mt-4">
      <div className="card">
        <div className="text-sm text-slate-400">Outbound clicks</div>
        <div className="text-3xl font-bold my-3">{total}</div>
        {analytics.days.map((d) => (
          <p key={d.day} className="text-sm flex justify-between">
            <span>{d.day.slice(0, 10)}</span>
            <span>{d.count}</span>
          </p>
        ))}
      </div>
      {(
        [
          ["Devices", analytics.devices],
          ["Referrer domains", analytics.referrers],
        ] as const
      ).map(([title, rows]) => (
        <div key={title} className="card">
          <h3 className="font-semibold mb-4">{title}</h3>
          {rows.length === 0 ? (
            <p className="text-sm text-slate-400">No recorded clicks</p>
          ) : (
            rows.map((r) => (
              <div key={r.label} className="mb-3">
                <p className="text-sm flex justify-between gap-2">
                  <span className="break-all">{r.label}</span>
                  <span>{r.count}</span>
                </p>
                <progress
                  className="w-full accent-emerald-400"
                  max={total || 1}
                  value={r.count}
                />
              </div>
            ))
          )}
        </div>
      ))}
    </section>
  );
}
function Dashboard({
  session,
  config,
  logout,
}: {
  session: Session;
  config: Config | null;
  logout: () => void;
}) {
  const [links, setLinks] = useState<Link[]>([]),
    [destination, setDestination] = useState(""),
    [code, setCode] = useState(""),
    [error, setError] = useState(""),
    [busy, setBusy] = useState(false),
    [editing, setEditing] = useState<Link | null>(null),
    [analytics, setAnalytics] = useState<Analytics | null>(null),
    [selected, setSelected] = useState<string>("");
  const [suggestionNotice, setSuggestionNotice] = useState("");
  const [copied, setCopied] = useState<string>("");
  const copyResetTimer = useRef<number | null>(null);
  const copyGeneration = useRef(0);
  useEffect(() => {
    return () => {
      // Ignore clipboard promises that settle after the dashboard unmounts.
      copyGeneration.current += 1;
      if (copyResetTimer.current !== null)
        window.clearTimeout(copyResetTimer.current);
    };
  }, []);
  async function copyShortLink(link: Link) {
    const generation = ++copyGeneration.current;
    try {
      await navigator.clipboard.writeText(location.origin + "/" + link.code);
      if (generation !== copyGeneration.current) return;
      if (copyResetTimer.current !== null)
        window.clearTimeout(copyResetTimer.current);
      setCopied(link.id);
      copyResetTimer.current = window.setTimeout(() => {
        setCopied("");
        copyResetTimer.current = null;
      }, 2000);
    } catch {
      if (generation === copyGeneration.current)
        setError("Copy unavailable; select the short URL instead.");
    }
  }
  const refresh = () =>
    api<Link[]>("/links")
      .then(setLinks)
      .catch((e) => setError(e.message));
  useEffect(() => {
    void refresh();
    const id = setInterval(refresh, 3000);
    return () => clearInterval(id);
  }, []);
  async function action(fn: () => Promise<unknown>) {
    setBusy(true);
    setError("");
    try {
      await fn();
      await refresh();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  function submit(e: FormEvent) {
    e.preventDefault();
    void action(async () => {
      await api(
        "/links",
        "POST",
        { destination, ...(code ? { code } : {}) },
        session.csrf,
      );
      setDestination("");
      setCode("");
      setSuggestionNotice("");
    });
  }
  return (
    <Shell config={config} session={session} onLogout={logout}>
      <div className="mb-8">
        <p className="text-sm text-emerald-400 font-semibold">
          WORKSPACE / LINKS
        </p>
        <h1 className="text-3xl font-bold mt-2">Your links</h1>
        <p className="text-slate-400 mt-2">
          Manage destinations and inspect scan results.
        </p>
      </div>
      <div className="grid grid-cols-2 md:grid-cols-4 gap-3 mb-6">
        {[
          ["Total", links.length],
          ["Safe", links.filter((l) => l.state === "SAFE").length],
          [
            "Needs attention",
            links.filter((l) =>
              ["UNKNOWN", "SUSPICIOUS", "BLOCKED"].includes(l.state),
            ).length,
          ],
          ["Pending", links.filter((l) => l.state === "PENDING").length],
        ].map(([label, n]) => (
          <div className="card" key={label}>
            <p className="text-sm text-slate-400">{label}</p>
            <p className="text-3xl font-bold mt-2">{n}</p>
          </div>
        ))}
      </div>
      <form className="card mb-6" onSubmit={submit}>
        <h2 className="font-bold text-lg mb-4">Create a short link</h2>
        <div className="grid md:grid-cols-[2fr_1fr_auto] gap-4 items-end">
          <div>
            <label htmlFor="destination">Destination URL</label>
            <input
              id="destination"
              type="url"
              placeholder="https://example.com/"
              value={destination}
              onChange={(e) => {
                setDestination(e.target.value);
                setSuggestionNotice("");
              }}
              required
            />
          </div>
          <div>
            <label htmlFor="code">Custom code (optional)</label>
            <input
              id="code"
              placeholder="my-link"
              value={code}
              onChange={(e) => {
                setCode(e.target.value);
                setSuggestionNotice("");
              }}
            />
          </div>
          <button disabled={busy} className="primary">
            Shorten link
          </button>
        </div>
        <button
          type="button"
          className="secondary mt-3 text-sm"
          disabled={busy || !destination}
          onClick={() =>
            void action(async () => {
              setSuggestionNotice("");
              const suggestion = await api<{ code: string; source?: "fallback" }>(
                "/suggest",
                "POST",
                { destination },
                session.csrf,
              );
              setCode(suggestion.code);
              setSuggestionNotice(
                suggestion.source === "fallback"
                  ? "AI unavailable. Suggested from hostname instead."
                  : "",
              );
            })
          }
        >
          Suggest code with AI
        </button>
        {suggestionNotice && (
          <p role="status" className="text-sm text-amber-300 mt-2">
            {suggestionNotice}
          </p>
        )}
        {config?.demo && (
          <div className="flex flex-wrap gap-2 mt-3">
            <button
              type="button"
              className="secondary text-sm"
              onClick={() => {
                setDestination("https://example.com/");
                setSuggestionNotice("");
              }}
            >
              Safe demo URL
            </button>
            <button
              type="button"
              className="secondary text-sm"
              onClick={() => {
                setDestination("https://paypal-account.example.invalid/");
                setSuggestionNotice("");
              }}
            >
              Fake scam demo URL
            </button>
          </div>
        )}
      </form>
      {error && (
        <p role="alert" className="mb-4 text-rose-300">
          {error}
        </p>
      )}
      <div className="space-y-3">
        {links.length === 0 && (
          <div className="card text-slate-400">
            No links yet. Create a link to start verification.
          </div>
        )}
        {links.map((l) => (
          <article key={l.id} className="card">
            <div className="flex flex-wrap justify-between gap-3">
              <div>
                <a className="font-mono text-lg" href={"/p/" + l.code}>
                  {location.host}/{l.code}
                </a>
                <p className="break-all text-sm text-slate-400 mt-1">
                  {l.destination}
                </p>
              </div>
              <div>
                <Badge state={l.state} />
                {!l.enabled && (
                  <span className="ml-2 text-xs text-slate-400">Disabled</span>
                )}
              </div>
            </div>
            <p className="text-sm text-slate-400 mt-3">
              Risk score: {l.risk_score ?? "—"} · version {l.version}
            </p>
            <div className="flex flex-wrap gap-2 mt-4">
              <a
                className="secondary rounded-lg px-4 py-2"
                href={"/p/" + l.code}
              >
                Preview
              </a>
              <button
                className="secondary"
                onClick={() => void copyShortLink(l)}
              >
                {copied === l.id ? "Copied!" : "Copy short link"}
              </button>
              <button className="secondary" onClick={() => setEditing(l)}>
                Edit
              </button>
              <button
                className="secondary"
                disabled={busy}
                onClick={() =>
                  void action(() =>
                    api(
                      "/links/" + l.id,
                      "PATCH",
                      { enabled: !l.enabled },
                      session.csrf,
                    ),
                  )
                }
              >
                {l.enabled ? "Disable" : "Enable"}
              </button>
              <button
                className="secondary"
                onClick={() =>
                  void action(async () => {
                    setSelected(l.id);
                    setAnalytics(
                      await api<Analytics>("/links/" + l.id + "/analytics"),
                    );
                  })
                }
              >
                Analytics
              </button>
              <button
                className="danger"
                disabled={busy}
                onClick={() => {
                  if (
                    confirm("Permanently delete this link and its analytics?")
                  )
                    void action(async () => {
                      await api(
                        "/links/" + l.id,
                        "DELETE",
                        undefined,
                        session.csrf,
                      );
                      if (selected === l.id) {
                        setSelected("");
                        setAnalytics(null);
                      }
                    });
                }}
              >
                Delete
              </button>
            </div>
            {editing?.id === l.id && (
              <form
                className="mt-4"
                onSubmit={(e) => {
                  e.preventDefault();
                  void action(async () => {
                    await api(
                      "/links/" + l.id,
                      "PATCH",
                      { destination: editing.destination },
                      session.csrf,
                    );
                    setEditing(null);
                  });
                }}
              >
                <label htmlFor={"edit-" + l.id}>New destination</label>
                <input
                  id={"edit-" + l.id}
                  type="url"
                  value={editing.destination}
                  onChange={(e) =>
                    setEditing({ ...editing, destination: e.target.value })
                  }
                  required
                />
                <div className="mt-2 flex gap-2">
                  <button className="primary" disabled={busy}>
                    Save and rescan
                  </button>
                  <button
                    type="button"
                    className="secondary"
                    onClick={() => setEditing(null)}
                  >
                    Cancel
                  </button>
                </div>
              </form>
            )}
            {selected === l.id && <AnalyticsPanel analytics={analytics} />}
          </article>
        ))}
      </div>
    </Shell>
  );
}
function App() {
  const [config, setConfig] = useState<Config | null>(null),
    [session, setSession] = useState<Session | null>(null),
    [loading, setLoading] = useState(true);
  const preview = location.pathname.startsWith("/p/");
  useEffect(() => {
    void api<Config>("/config")
      .then(setConfig)
      .catch(() => {});
    if (!preview)
      void api<Session>("/me")
        .then(setSession)
        .catch(() => {})
        .finally(() => setLoading(false));
  }, [preview]);
  if (preview)
    return (
      <Preview
        code={decodeURIComponent(location.pathname.slice(3))}
        config={config}
      />
    );
  if (loading)
    return (
      <Shell config={config}>
        <p>Loading…</p>
      </Shell>
    );
  return session ? (
    <Dashboard
      session={session}
      config={config}
      logout={() => {
        void api("/logout", "POST", undefined, session.csrf)
          .then(() => {
            setSession(null);
            history.replaceState({}, "", "/login");
          })
          .catch((e) => alert(e.message));
      }}
    />
  ) : (
    <Login config={config} onSession={setSession} />
  );
}
createRoot(document.getElementById("root")!).render(<App />);
