// Input and JSON guards, adapted from Safety Net Switchboard (MIT, Kevin Pinard).
// Nothing here sends a visitor's model key anywhere.

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);
const PRIVATE_HOST = /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[0-1])\.|169\.254\.|0\.0\.0\.0$|\[::\]$|\[::1\]$)/;
export const MAX_JSON_CHARS = 1_000_000;
export const MAX_HTML_CHARS = 1_500_000;
export const FETCH_TIMEOUT_MS = 15000;

export function isLoopbackHost(hostname) {
  return LOOPBACK.has(hostname);
}

export function isPrivateHostname(hostname) {
  const host = String(hostname || "").toLowerCase();
  if (isLoopbackHost(host)) return false;
  if (PRIVATE_HOST.test(host)) return true;
  if (host.endsWith(".local") || host.endsWith(".internal") || host === "metadata.google.internal") return true;
  return false;
}

/** True when a URL is safe to fetch from this page or the bridge. */
export function allowedPublicUrl(url, { allowLocalHttp = true } = {}) {
  let parsed;
  try { parsed = url instanceof URL ? url : new URL(url); } catch { return false; }
  if (parsed.username || parsed.password) return false;
  if (parsed.protocol === "https:") return !isPrivateHostname(parsed.hostname);
  if (parsed.protocol === "http:" && allowLocalHttp && isLoopbackHost(parsed.hostname)) return true;
  return false;
}

export function sameOriginUrl(base, path) {
  const root = new URL(base.endsWith("/") ? base : `${base}/`);
  const url = new URL(path, root);
  if (url.origin !== root.origin) throw new Error("That file is not on the site's own origin.");
  if (url.username || url.password) throw new Error("URLs with credentials are not allowed.");
  if (!allowedPublicUrl(url)) throw new Error("Only https:// (or local loopback http://) URLs are supported.");
  return url.href;
}

/** Normalize a visitor-entered site URL to a site base with no query or hash. */
export function normalizeSiteUrl(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) throw new Error("Enter a site URL, including https://.");
  let url;
  try { url = new URL(trimmed); } catch { throw new Error("Enter a full URL, including https://."); }
  if (url.username || url.password) throw new Error("URLs with credentials are not allowed.");
  if (!allowedPublicUrl(url)) {
    throw new Error("Only https:// URLs are supported, except local http://127.0.0.1 or http://localhost.");
  }
  if (isPrivateHostname(url.hostname)) {
    throw new Error("Private network addresses cannot be audited.");
  }
  if (url.pathname.endsWith("/agent-manifest.json")) {
    url.pathname = url.pathname.slice(0, -"/agent-manifest.json".length) || "/";
  }
  if (url.pathname.endsWith("/.well-known/agent-manifest.json")) {
    url.pathname = url.pathname.slice(0, -"/.well-known/agent-manifest.json".length) || "/";
  }
  url.search = "";
  url.hash = "";
  const href = url.href.replace(/\/$/, "");
  return href || url.origin;
}

export function safeHref(value) {
  if (typeof value !== "string" || !value.trim()) return null;
  try {
    const url = new URL(value, "https://invalid.example/");
    if (!allowedPublicUrl(url)) return null;
    return url.href;
  } catch {
    return null;
  }
}

export async function readLimited(response, maxChars) {
  const text = await response.text();
  if (text.length > maxChars) throw new Error("The response was larger than the size limit.");
  return text;
}

export async function fetchText(url, { timeoutMs = FETCH_TIMEOUT_MS, maxChars = MAX_JSON_CHARS, headers } = {}) {
  const href = typeof url === "string" ? url : url.href;
  if (!allowedPublicUrl(href)) throw new Error("That address is not allowed.");
  const response = await fetch(href, {
    credentials: "omit",
    redirect: "follow",
    headers,
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await readLimited(response, maxChars);
  return { response, text, href: response.url || href };
}

export async function fetchJson(url, options = {}) {
  const { response, text, href } = await fetchText(url, options);
  if (!response.ok) throw new Error(`${new URL(href).host} answered ${response.status}.`);
  try { return JSON.parse(text); } catch { throw new Error(`${new URL(href).host} did not return JSON.`); }
}

export function headerMap(headers) {
  const out = {};
  if (!headers) return out;
  const read = (name) => {
    if (typeof headers.get === "function") return headers.get(name);
    const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
    return key ? headers[key] : null;
  };
  for (const name of [
    "access-control-allow-origin",
    "content-type",
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
  ]) {
    const value = read(name);
    if (value) out[name] = value;
  }
  return out;
}
