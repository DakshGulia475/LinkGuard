const BUILTIN_SHORTENER_DOMAINS = new Set([
    "bit.ly",
    "bitly.com",
    "t.co",
    "tinyurl.com",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "cutt.ly",
    "shorturl.at",
    "tiny.cc",
    "rb.gy",
    "t.ly",
    "s.id",
    "v.gd",
    "clck.ru",
    "bl.ink",
    "lnkd.in",
    "youtu.be",
    "amzn.to",
    "fb.me",
    "g.co",
    "aka.ms"
]);

export function isShortenerHostname(hostname) {
    if (!hostname || typeof hostname !== "string") {
        return false;
    }

    const normalized = hostname.trim().toLowerCase().replace(/\.$/, "");
    if (BUILTIN_SHORTENER_DOMAINS.has(normalized)) {
        return true;
    }

    if (normalized.startsWith("www.")) {
        return BUILTIN_SHORTENER_DOMAINS.has(normalized.slice(4));
    }

    return false;
}

export { BUILTIN_SHORTENER_DOMAINS };
export default isShortenerHostname;
