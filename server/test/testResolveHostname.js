import test from "node:test";
import assert from "node:assert/strict";
import resolveHostname from "../utils/resolveHostname.js";

const BLOCKED_INPUTS = [
    "localhost",
    "api.localhost",
    "intranet",
    "service.internal",
    "invalid-domain.example",
    "-bad.example.com",
    "good..example.com",
    "not a hostname",
    "",
    "127.0.0.1",
    "192.168.1.25",
    "169.254.169.254",
    "10.0.0.1",
    "::1",
    "::ffff:192.168.1.25"
];

test("resolveHostname blocks prohibited internal, invalid, and private IP targets", async () => {
    for (const input of BLOCKED_INPUTS) {
        await assert.rejects(
            () => resolveHostname(input),
            (err) => Boolean(err && err.code)
        );
    }
});

test("resolveHostname resolves public IP literals directly", async () => {
    const ips = await resolveHostname("93.184.216.34");
    assert.deepEqual(ips, ["93.184.216.34"]);
});

test("resolveHostname resolves public domains via DoH and rejects DNS rebinding to private IPs", async () => {
    const originalFetch = globalThis.fetch;

    try {
        // 1. Valid public DoH response
        globalThis.fetch = async (url) => {
            const parsed = new URL(url);
            const name = parsed.searchParams.get("name");
            const type = parsed.searchParams.get("type");
            const expectedType = type === "A" ? 1 : 28;
            return {
                ok: true,
                json: async () => ({
                    Status: 0,
                    TC: false,
                    Question: [{ name, type: expectedType }],
                    Answer: type === "A" ? [{ type: 1, data: "93.184.216.34" }] : []
                })
            };
        };

        const publicIps = await resolveHostname("example.com", { bypassCache: true });
        assert.deepEqual(publicIps, ["93.184.216.34"]);

        // 2. DNS rebinding to private IP must be rejected
        globalThis.fetch = async (url) => {
            const parsed = new URL(url);
            const name = parsed.searchParams.get("name");
            const type = parsed.searchParams.get("type");
            const expectedType = type === "A" ? 1 : 28;
            return {
                ok: true,
                json: async () => ({
                    Status: 0,
                    TC: false,
                    Question: [{ name, type: expectedType }],
                    Answer: type === "A" ? [{ type: 1, data: "127.0.0.1" }] : []
                })
            };
        };

        await assert.rejects(
            () => resolveHostname("rebind.example.com", { bypassCache: true }),
            { code: "DESTINATION_PROHIBITED" }
        );
    } finally {
        globalThis.fetch = originalFetch;
    }
});
