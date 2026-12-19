import test from "node:test";
import assert from "node:assert/strict";
import validateHostname from "../utils/validateHostname.js";

const hostnames = [
    ["example.com", true],
    ["google.com", true],
    ["api.example.com", true],
    ["localhost", false],
    ["api.localhost", false],
    ["intranet", false],
    ["my-server.local", false],
    ["service.internal", false],
    ["invalid-domain.example", false],
    ["-bad.example.com", false],
    ["good..example.com", false],
    ["192.168.1.25", false],
    ["", false],
    ["not a hostname", false]
];

test("validateHostname classifies valid, internal, and invalid hostnames", () => {
    for (const [hostname, expected] of hostnames) {
        assert.equal(
            validateHostname(hostname),
            expected,
            `Expected validateHostname(${JSON.stringify(hostname)}) === ${expected}`
        );
    }
});
