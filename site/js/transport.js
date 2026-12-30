// Fetch public files either directly (when the target sends CORS) or through the
// Agent Checkpoint bridge. The bridge is used only for public URLs the visitor named.
import { allowedPublicUrl, fetchText, headerMap, MAX_HTML_CHARS, MAX_JSON_CHARS } from "./guards.js";

async function bridgeFetch(url, timeoutMs) {
  const bridge = bridgeBase();
  if (!bridge) return null;
  const proxied = await fetch(`${bridge}/fetch?url=${encodeURIComponent(url)}`, {
    credentials: "omit",
    signal: AbortSignal.timeout(timeoutMs + 2000),
  });
  const payload = await proxied.json();
  if (!proxied.ok) return { ok: false, status: payload.status || proxied.status, url, headers: {}, text: "", via: "bridge", error: payload.error || "The bridge could not fetch that URL." };
  return {
    ok: payload.status >= 200 && payload.status < 300,
    status: payload.status,
    url: payload.finalUrl || url,
    headers: payload.headers || {},
    text: String(payload.body || ""),
    via: "bridge",
    corsReadable: (payload.headers || {})["access-control-allow-origin"] === "*",
  };
}

export function bridgeBase() {
  if (typeof window !== "undefined" && window.CHECKPOINT_BRIDGE) return window.CHECKPOINT_BRIDGE.replace(/\/$/, "");
  return "";
}

export async function fetchPublic(url, { maxChars = MAX_JSON_CHARS, timeoutMs = 15000 } = {}) {
  if (!allowedPublicUrl(url)) throw new Error("That address is not allowed.");
  try {
    const direct = await fetchText(url, { maxChars, timeoutMs });
    const headers = headerMap(direct.response.headers);
    // Page JavaScript cannot read Access-Control-Allow-Origin on a cross-origin
    // response. Ask the bridge for the real header when it is configured.
    if (!headers["access-control-allow-origin"]) {
      try {
        const probed = await bridgeFetch(url, timeoutMs);
        if (probed?.headers?.["access-control-allow-origin"]) headers["access-control-allow-origin"] = probed.headers["access-control-allow-origin"];
      } catch { /* keep the browser result */ }
    }
    return {
      ok: direct.response.ok,
      status: direct.response.status,
      url: direct.href,
      headers,
      text: direct.text,
      via: "browser",
      corsReadable: true,
    };
  } catch (error) {
    try {
      const probed = await bridgeFetch(url, timeoutMs);
      if (!probed) {
        return {
          ok: false,
          status: 0,
          url,
          headers: {},
          text: "",
          via: "browser",
          corsReadable: false,
          error: error.message || "The browser could not read that file.",
        };
      }
      if (probed.text.length > maxChars) throw new Error("The response was larger than the size limit.");
      return probed;
    } catch (bridgeError) {
      return {
        ok: false,
        status: 0,
        url,
        headers: {},
        text: "",
        via: "bridge",
        corsReadable: false,
        error: bridgeError.message || error.message || "The file could not be read.",
      };
    }
  }
}

export async function fetchHtml(url) {
  return fetchPublic(url, { maxChars: MAX_HTML_CHARS });
}

export async function fetchKev() {
  try {
    const direct = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", {
      credentials: "omit",
      signal: AbortSignal.timeout(20000),
    });
    if (direct.ok) return { ok: true, via: "browser", data: await direct.json() };
  } catch { /* CISA does not send CORS, so the browser path usually fails. */ }
  const bridge = bridgeBase();
  if (!bridge) return { ok: false, error: "CISA's Known Exploited Vulnerabilities feed does not allow browser CORS, and the bridge is not configured." };
  try {
    const response = await fetch(`${bridge}/kev`, { credentials: "omit", signal: AbortSignal.timeout(25000) });
    if (!response.ok) return { ok: false, error: `The bridge could not read the CISA feed (${response.status}).` };
    return { ok: true, via: "bridge", data: await response.json() };
  } catch (error) {
    return { ok: false, error: error.message || "The bridge could not read the CISA feed." };
  }
}
