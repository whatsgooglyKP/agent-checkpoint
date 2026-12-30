#!/usr/bin/env node
// Minimal public-fetch bridge for Agent Checkpoint.
// Needed because CISA's KEV feed and most site HTML do not send browser CORS headers.
// It fetches only public http(s) URLs, follows a small number of redirects, caps size,
// and never forwards cookies or caller credentials.
import { createServer } from "node:http";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

const PORT = Number(process.env.PORT || 8281);
const HOST = process.env.HOST || "0.0.0.0";
const MAX_BYTES = 8_000_000;
const TIMEOUT_MS = 15000;
const hits = new Map();

function clientIp(req) {
  return req.socket.remoteAddress || "unknown";
}

function rateLimit(ip) {
  const now = Date.now();
  const windowMs = 60_000;
  const list = (hits.get(ip) || []).filter((t) => now - t < windowMs);
  if (list.length >= 40) return false;
  list.push(now);
  hits.set(ip, list);
  return true;
}

function send(res, status, body, headers = {}) {
  const payload = typeof body === "string" ? body : JSON.stringify(body);
  res.writeHead(status, {
    "Content-Type": typeof body === "string" ? "text/plain; charset=utf-8" : "application/json; charset=utf-8",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    ...headers,
  });
  res.end(payload);
}

function isPrivateIp(ip) {
  if (ip === "127.0.0.1" || ip === "::1") return false; // loopback allowed only for local development targets checked below
  if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("169.254.") || ip.startsWith("127.")) return true;
  const m = ip.match(/^172\.(\d+)\./);
  if (m && Number(m[1]) >= 16 && Number(m[1]) <= 31) return true;
  if (ip === "::" || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80")) return true;
  return false;
}

async function assertPublicUrl(raw) {
  let url;
  try { url = new URL(raw); } catch { throw new Error("Enter a full URL."); }
  if (url.username || url.password) throw new Error("URLs with credentials are not allowed.");
  const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.protocol === "http:" && !loopback) throw new Error("Only https URLs are allowed, except local loopback.");
  if (url.protocol !== "https:" && url.protocol !== "http:") throw new Error("Only http(s) URLs are allowed.");
  if (!loopback) {
    const addresses = isIP(url.hostname) ? [{ address: url.hostname }] : await lookup(url.hostname, { all: true });
    for (const item of addresses) {
      if (isPrivateIp(item.address)) throw new Error("Private network addresses cannot be fetched.");
    }
  }
  return url;
}

async function fetchPublic(raw) {
  const url = await assertPublicUrl(raw);
  const response = await fetch(url, {
    redirect: "follow",
    credentials: "omit",
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: { "User-Agent": "AgentCheckpointBridge/0.1" },
  });
  const buf = Buffer.from(await response.arrayBuffer());
  if (buf.length > MAX_BYTES) throw new Error("The response was larger than the size limit.");
  const headers = {};
  for (const name of ["access-control-allow-origin", "content-type", "content-security-policy", "strict-transport-security"]) {
    const value = response.headers.get(name);
    if (value) headers[name] = value;
  }
  return {
    status: response.status,
    finalUrl: response.url,
    redirected: response.redirected,
    headers,
    body: buf.toString("utf8"),
  };
}

const server = createServer(async (req, res) => {
  if (req.method === "OPTIONS") return send(res, 204, "");
  if (req.method !== "GET") return send(res, 405, { error: "Only GET is supported." });
  if (!rateLimit(clientIp(req))) return send(res, 429, { error: "Too many requests. Try again in a minute." });
  const url = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);
  try {
    if (url.pathname === "/health") return send(res, 200, { ok: true, service: "agent-checkpoint-bridge" });
    if (url.pathname === "/kev") {
      const payload = await fetchPublic("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
      return send(res, 200, payload.body, { "Content-Type": "application/json; charset=utf-8" });
    }
    if (url.pathname === "/fetch") {
      const target = url.searchParams.get("url");
      if (!target) return send(res, 400, { error: "Missing url." });
      const payload = await fetchPublic(target);
      return send(res, 200, payload);
    }
    return send(res, 404, { error: "Not found." });
  } catch (error) {
    return send(res, 400, { error: error.message || "Fetch failed." });
  }
});

server.listen(PORT, HOST, () => {
  console.log(`Agent Checkpoint bridge on http://${HOST}:${PORT}`);
});
