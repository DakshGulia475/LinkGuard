import test from "node:test";
import assert from "node:assert/strict";
import validateurl from "../utils/validateurl.js";

const cases = [
    ["https://example.com", true],
    ["http://google.com", true],
    ["https://example.com/path?q=1", true],
    ["ftp://example.com", false],
    ["javascript:alert(1)", false],
    ["file:///etc/passwd", false],
    ["example.com", false],
    ["", false],
    ["   ", false],
    [null, false],
    [123, false],
    ["not a url", false]
];

test("validateurl accepts only absolute HTTP/HTTPS URLs", () => {
    for (const [input, expected] of cases) {
        assert.equal(
            validateurl(input),
            expected,
            `Expected validateurl(${JSON.stringify(input)}) === ${expected}`
        );
    }
});
