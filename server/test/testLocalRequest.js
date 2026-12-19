import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { requestUrlCore } from "../utils/requestUrl.js";

function startEphemeralServer() {
    return new Promise((resolve) => {
        const server = http.createServer((req, res) => {
            if (req.url === "/redirect") {
                res.writeHead(302, { Location: "/" });
                res.end();
                return;
            }
            if (req.url === "/large") {
                res.writeHead(200, { "Content-Type": "text/plain" });
                res.end("x".repeat(80 * 1024));
                return;
            }
            if (req.url === "/slow") {
                setTimeout(() => {
                    if (!res.writableEnded) {
                        res.writeHead(200, { "Content-Type": "text/plain" });
                        res.end("ok");
                    }
                }, 1500);
                return;
            }
            res.writeHead(200, { "Content-Type": "text/plain" });
            res.end("ok");
        });
        server.listen(0, "127.0.0.1", () => {
            const addr = server.address();
            resolve({ server, port: addr.port });
        });
    });
}

test("local transport core handles redirects, large responses, and timeouts safely", async (t) => {
    const { server, port } = await startEphemeralServer();
    t.after(() => new Promise((r) => server.close(r)));

    const redirect = await requestUrlCore(`http://127.0.0.1:${port}/redirect`, "127.0.0.1");
    assert.equal(redirect.statusCode, 302);
    assert.equal(redirect.headers.location, "/");

    const large = await requestUrlCore(`http://127.0.0.1:${port}/large`, "127.0.0.1", {
        maxResponseBytes: 64 * 1024
    });
    assert.equal(large.bodyTruncated, true);
    assert.equal(large.responseBytes, 64 * 1024);

    await assert.rejects(
        () => requestUrlCore(`http://127.0.0.1:${port}/slow`, "127.0.0.1", { timeoutMs: 150 }),
        { code: "REQUEST_TIMEOUT" }
    );
});
