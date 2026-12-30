#!/usr/bin/env node
// Captures real public responses for labeled offline fixtures. Never invents a body.
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "fixtures");
mkdirSync(OUT, { recursive: true });

async function save(name, url, init) {
  const response = await fetch(url, { ...init, signal: AbortSignal.timeout(20000) });
  const body = await response.text();
  const headers = {};
  for (const key of ["content-type", "access-control-allow-origin"]) {
    const value = response.headers.get(key);
    if (value) headers[key] = value;
  }
  const record = {
    label: "FIXTURE captured from a real public response. Not a live result.",
    capturedAt: new Date().toISOString(),
    source: url,
    status: response.status,
    headers,
    body,
  };
  writeFileSync(join(OUT, name), `${JSON.stringify(record, null, 2)}\n`);
  console.log(`${name} ${response.status} ${body.length} chars from ${url}`);
}

await save("sns-navigator-manifest.json", "https://sns-navigator.onrender.com/agent-manifest.json");
await save("sns-navigator-well-known-manifest.json", "https://sns-navigator.onrender.com/.well-known/agent-manifest.json");
await save("sns-navigator-network.json", "https://sns-navigator.onrender.com/safety_net_navigator.network.json");
await save("sns-navigator-links.json", "https://sns-navigator.onrender.com/links.json");
await save("sns-navigator-home.json", "https://sns-navigator.onrender.com/");
await save("sns-snap-manifest.json", "https://sns-snap-fl.onrender.com/agent-manifest.json");
await save("osv-empty-or-real.json", "https://api.osv.dev/v1/querybatch", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ queries: [] }),
});
const kev = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { signal: AbortSignal.timeout(20000) });
const kevJson = await kev.json();
writeFileSync(join(OUT, "cisa-kev-meta.json"), `${JSON.stringify({
  label: "FIXTURE captured from the real CISA KEV feed. The offline copy keeps catalog metadata and CVE ids only, so tests stay small. Live mode reads the full feed.",
  capturedAt: new Date().toISOString(),
  source: "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
  status: kev.status,
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    title: kevJson.title,
    catalogVersion: kevJson.catalogVersion,
    dateReleased: kevJson.dateReleased,
    count: kevJson.count,
    vulnerabilities: (kevJson.vulnerabilities || []).map((item) => ({ cveID: item.cveID })),
  }),
}, null, 2)}\n`);
console.log("cisa-kev-meta.json", kev.status, kevJson.count);
