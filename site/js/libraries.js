// Identify JavaScript libraries and versions from real page markup and lockfiles.
// Never invents a package or a version.

const CDN_PATTERNS = [
  { re: /cdn\.jsdelivr\.net\/npm\/(@[^/]+\/[^@/]+|[^@/]+)@([^/]+)/i, ecosystem: "npm" },
  { re: /unpkg\.com\/(@[^/]+\/[^@/]+|[^@/]+)@([^/]+)/i, ecosystem: "npm" },
  { re: /cdnjs\.cloudflare\.com\/ajax\/libs\/([^/]+)\/([^/]+)/i, ecosystem: "cdnjs" },
  { re: /ajax\.googleapis\.com\/ajax\/libs\/([^/]+)\/([^/]+)/i, ecosystem: "google-cdn" },
];

const BANNER_PATTERNS = [
  { name: "jquery", re: /jQuery(?: JavaScript Library)? v(\d+\.\d+\.\d+)/i, ecosystem: "npm" },
  { name: "lodash", re: /lodash(?:\.min)?\.js.*?(\d+\.\d+\.\d+)/i, ecosystem: "npm" },
  { name: "bootstrap", re: /Bootstrap v(\d+\.\d+\.\d+)/i, ecosystem: "npm" },
  { name: "react", re: /react(?:\.production|\.development)?(?:\.min)?\.js.*?(\d+\.\d+\.\d+)/i, ecosystem: "npm" },
];

export function extractScriptUrls(html, baseUrl) {
  const urls = [];
  const re = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;
  let match;
  while ((match = re.exec(html))) {
    try { urls.push(new URL(match[1], baseUrl).href); } catch { /* skip bad src */ }
  }
  return urls;
}

export function librariesFromScriptUrl(scriptUrl) {
  const found = [];
  for (const pattern of CDN_PATTERNS) {
    const match = scriptUrl.match(pattern.re);
    if (!match) continue;
    found.push({
      name: match[1],
      version: match[2].replace(/\.min\.js$/i, "").replace(/\.js$/i, ""),
      ecosystem: pattern.ecosystem === "npm" ? "npm" : "npm",
      source: scriptUrl,
      evidence: "script URL",
    });
  }
  return found;
}

export function librariesFromBanner(text, source) {
  const found = [];
  const sample = String(text || "").slice(0, 4000);
  for (const pattern of BANNER_PATTERNS) {
    const match = sample.match(pattern.re);
    if (match) found.push({ name: pattern.name, version: match[1], ecosystem: pattern.ecosystem, source, evidence: "version banner" });
  }
  return found;
}

export function parsePackageJson(text) {
  const data = JSON.parse(text);
  const found = [];
  for (const field of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const block = data[field];
    if (!block || typeof block !== "object") continue;
    for (const [name, range] of Object.entries(block)) {
      const version = String(range).replace(/^[~^>=<\s]+/, "").split(" ")[0];
      if (/^\d+\.\d+\.\d+/.test(version)) {
        found.push({ name, version, ecosystem: "npm", source: "package.json", evidence: field });
      } else {
        found.push({ name, version: null, range: String(range), ecosystem: "npm", source: "package.json", evidence: field, unresolved: true });
      }
    }
  }
  return found;
}

export function parseRequirementsTxt(text) {
  const found = [];
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith("#") || line.startsWith("-")) continue;
    const match = line.match(/^([A-Za-z0-9_.-]+)\s*(?:==|===)\s*([A-Za-z0-9_.+-]+)/);
    if (match) found.push({ name: match[1], version: match[2], ecosystem: "PyPI", source: "requirements.txt", evidence: "pinned requirement" });
    else {
      const name = line.split(/[<>=!~\[]/)[0].trim();
      if (name) found.push({ name, version: null, ecosystem: "PyPI", source: "requirements.txt", evidence: "unpinned requirement", unresolved: true });
    }
  }
  return found;
}

export function uniqueLibraries(list) {
  const seen = new Set();
  const out = [];
  for (const item of list) {
    const key = `${item.ecosystem}:${item.name}:${item.version || item.range || ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

export function osvQueries(libraries) {
  return libraries
    .filter((lib) => lib.version && (lib.ecosystem === "npm" || lib.ecosystem === "PyPI"))
    .map((lib) => ({ package: { name: lib.name, ecosystem: lib.ecosystem }, version: lib.version }));
}
