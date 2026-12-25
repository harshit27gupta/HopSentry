import http from "node:http";
import https from "node:https";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import ipaddr from "ipaddr.js";

export class UnsafeUrl extends Error {}

// Fixed, user-facing categories. Never persist the underlying HTTP/DNS/TLS
// exception or anything supplied by the remote page.
const fetchFailureReasons = {
  timeout: "The destination timed out.",
  tooLarge: "The page exceeds the size limit (byte limit).",
  certificate: "The destination has a TLS certificate problem.",
  notFound: "Destination site not found, or the requested page does not exist.",
  refused: "The destination refused access.",
} as const;
type FetchFailureCategory = keyof typeof fetchFailureReasons;

export class PageFetchError extends Error {
  constructor(readonly category: FetchFailureCategory) {
    super(fetchFailureReasons[category]);
  }
}

export function finalScanFailureReason(error: unknown): string {
  const generic = "Verification could not finish after retries.";
  return error instanceof PageFetchError &&
    Object.hasOwn(fetchFailureReasons, error.category)
    ? generic + " " + fetchFailureReasons[error.category]
    : generic;
}

// These are structured system error codes, not free-text error messages.
// Unknown errors intentionally remain generic.
const certificateErrors = new Set([
  "ERR_TLS_CERT_ALTNAME_INVALID",
  "CERT_HAS_EXPIRED",
  "CERT_NOT_YET_VALID",
  "CERT_REVOKED",
  "CERT_SIGNATURE_FAILURE",
  "DEPTH_ZERO_SELF_SIGNED_CERT",
  "SELF_SIGNED_CERT_IN_CHAIN",
  "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
  "UNABLE_TO_GET_ISSUER_CERT",
  "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
]);

function categorizedFetchError(error: unknown): unknown {
  if (error instanceof UnsafeUrl || error instanceof PageFetchError)
    return error;
  const code = (error as NodeJS.ErrnoException | undefined)?.code;
  if (typeof code !== "string") return error;
  if (code === "ETIMEDOUT" || code === "ESOCKETTIMEDOUT")
    return new PageFetchError("timeout");
  if (certificateErrors.has(code)) return new PageFetchError("certificate");
  if (code === "ENOTFOUND" || code === "EAI_NONAME")
    return new PageFetchError("notFound");
  if (code === "ECONNREFUSED") return new PageFetchError("refused");
  return error;
}
export type Address = { address: string; family: number };
export type Resolve = (host: string) => Promise<Address[]>;
export type Response = {
  status: number;
  location?: string;
  text: string;
  contentType: string;
};
export type Transport = (
  url: URL,
  address: Address,
  signal: AbortSignal,
  maxBytes: number,
) => Promise<Response>;
export type Page = { finalUrl: string; html: string; simulated: boolean };
export interface PageFetcher {
  fetch(url: string): Promise<Page>;
}

export function publicIP(address: string): boolean {
  try {
    const ip = ipaddr.process(address);
    if (ip.range() !== "unicast") return false;
    // Global IPv6 unicast only; additionally deny special-purpose tunnelling ranges.
    if (ip.kind() === "ipv6") {
      const v6 = ip as ipaddr.IPv6;
      if (!v6.match(ipaddr.IPv6.parse("2000::"), 3)) return false;
      for (const [prefix, bits] of [
        ["2001::", 23],
        ["2001:db8::", 32],
        ["2002::", 16],
        ["3fff::", 20],
      ] as const) {
        if (v6.match(ipaddr.IPv6.parse(prefix), bits)) return false;
      }
    }
    return true;
  } catch {
    return false;
  }
}
export function parseDestination(raw: string): URL {
  if (raw.length > 2048 || /[\u0000-\u0020\u007f\\]/.test(raw))
    throw new UnsafeUrl("Malformed URL");
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new UnsafeUrl("Malformed URL");
  }
  if (
    !["http:", "https:"].includes(url.protocol) ||
    url.username ||
    url.password
  )
    throw new UnsafeUrl("Only HTTP(S) without credentials is allowed");
  if (url.port && !["80", "443"].includes(url.port))
    throw new UnsafeUrl("Disallowed port");
  const host = url.hostname
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "")
    .toLowerCase();
  if (
    !host ||
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "metadata.google.internal"
  )
    throw new UnsafeUrl("Local destination is prohibited");
  if (isIP(host)) {
    if (!publicIP(host)) throw new UnsafeUrl("Non-public IP address");
  } else if (
    host.length > 253 ||
    host.split(".").some((label) => label.length > 63)
  ) {
    // WHATWG URL has already canonicalized the host to ASCII (including
    // IDN/punycode). A trailing root dot does not count toward the DNS name.
    throw new UnsafeUrl("Destination hostname exceeds the DNS length limit");
  }
  return url;
}

const resolveDNS: Resolve = (host) =>
  lookup(host, { all: true, verbatim: true });

export const pinnedRequest: Transport = (url, address, signal, maxBytes) =>
  new Promise((resolve, reject) => {
    const client = url.protocol === "https:" ? https : http;
    const host = url.hostname.replace(/^\[|\]$/g, "");
    // Override DNS resolution while keeping URL hostname for Host and TLS verification.
    const request = client.request(
      url,
      {
        method: "GET",
        agent: false,
        signal,
        family: address.family,
        servername: isIP(host) ? undefined : host,
        lookup: (_host, _options, cb) =>
          cb(null, address.address, address.family),
        headers: {
          "User-Agent": "HopSentry-Scanner/0.1",
          Accept: "text/html,application/json,text/plain",
          "Accept-Encoding": "identity",
        },
      },
      (response) => {
        const status = response.statusCode ?? 0;
        if ([301, 302, 303, 307, 308].includes(status)) {
          response.destroy();
          resolve({
            status,
            location: response.headers.location,
            text: "",
            contentType: "",
          });
          return;
        }
        const encoding = response.headers["content-encoding"];
        if (encoding && encoding !== "identity") {
          response.destroy();
          reject(new Error("Unsupported content encoding"));
          return;
        }
        const chunks: Buffer[] = [];
        let size = 0;
        response.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxBytes) {
            // Reject before destroying the socket: its aborted event can
            // otherwise win the race and hide the actual failure category.
            const error = new PageFetchError("tooLarge");
            reject(error);
            request.destroy(error);
            return;
          }
          chunks.push(chunk);
        });
        response.on("end", () =>
          resolve({
            status,
            text: Buffer.concat(chunks).toString("utf8"),
            contentType: String(response.headers["content-type"] ?? ""),
          }),
        );
        response.on("error", reject);
        response.on("aborted", () => reject(new Error("Truncated response")));
      },
    );
    request.on("error", reject);
    request.on("socket", (socket) =>
      socket.once("connect", () => {
        if (
          !socket.remoteAddress ||
          ipaddr.process(socket.remoteAddress).toString() !==
            ipaddr.process(address.address).toString()
        )
          request.destroy(
            new UnsafeUrl("Connected IP differs from checked IP"),
          );
      }),
    );
    request.end();
  });

export class SafeFetcher implements PageFetcher {
  constructor(
    private readonly resolve: Resolve = resolveDNS,
    private readonly transport: Transport = pinnedRequest,
  ) {}
  async get(raw: string): Promise<{ finalUrl: string; response: Response }> {
    const signal = AbortSignal.timeout(5000);
    return await new Promise((resolve, reject) => {
      const abort = () => reject(new PageFetchError("timeout"));
      signal.addEventListener("abort", abort, { once: true });
      this.follow(raw, signal)
        .then(resolve, (error) => reject(categorizedFetchError(error)))
        .finally(() => signal.removeEventListener("abort", abort));
    });
  }
  private async follow(raw: string, signal: AbortSignal) {
    let url = parseDestination(raw);
    for (let hop = 0; hop <= 3; hop++) {
      signal.throwIfAborted();
      const host = url.hostname.replace(/^\[|\]$/g, "");
      const addresses = isIP(host)
        ? [{ address: host, family: isIP(host) }]
        : await this.resolve(host);
      signal.throwIfAborted();
      if (!addresses.length) throw new PageFetchError("notFound");
      if (
        addresses.some(
          (a) => !publicIP(a.address) || isIP(a.address) !== a.family,
        )
      )
        throw new UnsafeUrl("DNS contains a non-public IP address");
      const response = await this.transport(
        url,
        addresses[0],
        signal,
        1024 * 1024,
      );
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        if (hop === 3 || !response.location)
          throw new Error("Redirect limit or missing location");
        url = parseDestination(new URL(response.location, url).href);
        continue;
      }
      if (response.status === 404 || response.status === 410)
        throw new PageFetchError("notFound");
      if (response.status === 401 || response.status === 403)
        throw new PageFetchError("refused");
      if (response.status < 200 || response.status >= 300)
        throw new Error("Destination returned non-success status");
      return { finalUrl: url.href, response };
    }
    throw new Error("Redirect limit");
  }
  async fetch(raw: string): Promise<Page> {
    const result = await this.get(raw);
    if (
      !/^(text\/html|text\/plain|application\/xhtml\+xml)(?:;|$)/i.test(
        result.response.contentType,
      )
    )
      throw new Error("Unsupported page content type");
    return {
      finalUrl: result.finalUrl,
      html: result.response.text,
      simulated: false,
    };
  }
}
export class DemoFetcher implements PageFetcher {
  async fetch(raw: string): Promise<Page> {
    const url = parseDestination(raw);
    if (url.href === "https://example.com/")
      return {
        finalUrl: url.href,
        html: "<h1>Example documentation</h1><p>Public demo content.</p>",
        simulated: true,
      };
    if (url.href === "https://paypal-account.example.invalid/")
      return {
        finalUrl: url.href,
        html: '<h1>PayPal account verification</h1><form><input type="password"></form>',
        simulated: true,
      };
    throw new Error("Demo scanner supports only the two documented fixtures");
  }
}
