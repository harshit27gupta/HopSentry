import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { pinnedRequest } from "../src/fetcher.js";
test("transport pins DNS while preserving Host and bounds actual response bytes", async () => {
  // Unit-test the transport in isolation with an ephemeral local socket. The
  // public SafeFetcher never authorizes this address or test port.
  const server = http.createServer((req, res) => {
    assert.match(req.headers.host ?? "", /^unresolvable\.invalid:/);
    res.setHeader("content-type", "text/html");
    res.end(req.url === "/big" ? "x".repeat(1024 * 1024 + 1) : "<p>pinned</p>");
  });
  await new Promise<void>((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", resolve);
  });
  try {
    const port = (server.address() as AddressInfo).port;
    const address = { address: "127.0.0.1", family: 4 };
    const response = await pinnedRequest(
      new URL("http://unresolvable.invalid:" + port + "/"),
      address,
      AbortSignal.timeout(5000),
      1024 * 1024,
    );
    assert.equal(response.text, "<p>pinned</p>");
    await assert.rejects(
      pinnedRequest(
        new URL("http://unresolvable.invalid:" + port + "/big"),
        address,
        AbortSignal.timeout(5000),
        1024 * 1024,
      ),
      /byte limit|aborted|Truncated/,
    );
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});
