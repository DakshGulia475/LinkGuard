import test from "node:test";
import assert from "node:assert/strict";
import requestUrl from "../utils/requestUrl.js";

test("requestUrl rejects prohibited private/loopback IPs, protocols, ports, credentials, and invalid URLs", async () => {
    await assert.rejects(
        async () => requestUrl("http://127.0.0.1", "127.0.0.1"),
        { code: "DESTINATION_PROHIBITED" }
    );
    await assert.rejects(
        async () => requestUrl("http://192.168.1.1", "192.168.1.1"),
        { code: "DESTINATION_PROHIBITED" }
    );
    await assert.rejects(
        async () => requestUrl("http://[::1]", "::1"),
        { code: "DESTINATION_PROHIBITED" }
    );
    await assert.rejects(
        async () => requestUrl("ftp://example.com", "93.184.216.34"),
        { code: "URL_INVALID" }
    );
    await assert.rejects(
        async () => requestUrl("https://example.com:8443", "93.184.216.34"),
        { code: "URL_INVALID" }
    );
    await assert.rejects(
        async () => requestUrl("https://user:pass@example.com", "93.184.216.34"),
        { code: "URL_INVALID" }
    );
    await assert.rejects(
        async () => requestUrl("not a valid URL", "93.184.216.34"),
        { code: "URL_INVALID" }
    );
    await assert.rejects(
        async () => requestUrl("https://example.com", "not-an-ip"),
        { code: "DESTINATION_PROHIBITED" }
    );
});
