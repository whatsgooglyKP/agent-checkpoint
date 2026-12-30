#!/usr/bin/env node
// MVP Profile 0.3 file audit for Agent Checkpoint.
// Adapted from Safety Net Switchboard tools/audit-spec.mjs (MIT, Kevin Pinard).
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const RUNTIME_FILES = [
  "runtime/index.js",
  "runtime/engine.js",
  "runtime/action-bridge.js",
  "runtime/sandbox-worker.js",
  "runtime/otari-connect.js",
];

export async function auditSite({ folder, baseUrl = null, production = false, minAgents = 1 }) {
  const errors = [];
  const dir = resolve(folder);
  const manifestPath = join(dir, "agent-manifest.json");
  if (!existsSync(manifestPath)) return [`Missing agent-manifest.json in ${dir}`];
  const wellKnown = join(dir, ".well-known", "agent-manifest.json");
  if (!existsSync(wellKnown)) errors.push("Missing /.well-known/agent-manifest.json");
  let manifest;
  try { manifest = JSON.parse(readFileSync(manifestPath, "utf8")); }
  catch (e) { return [`Invalid JSON in agent-manifest.json: ${e.message}`]; }
  if (!Array.isArray(manifest.networks) || !manifest.networks.length) errors.push("agent-manifest.json must declare at least one network");
  const net = manifest.networks?.[0] || {};
  for (const key of ["name", "front_man", "hocon"]) {
    if (!net[key] || typeof net[key] !== "string") errors.push(`manifest.networks[0] missing string "${key}"`);
  }
  if (!manifest.llm_router?.base_url?.startsWith("https://")) errors.push("manifest.llm_router.base_url must be an https:// URL");
  if (manifest.llm_router?.mock !== false) errors.push("manifest.llm_router.mock must be false");
  if (!manifest.peer_policy || !["closed", "open"].includes(manifest.peer_policy.mode)) errors.push("manifest.peer_policy.mode must be closed or open");
  if (!Array.isArray(manifest.allowed_peers)) errors.push("manifest.allowed_peers must be an array");
  const netFile = resolve(dir, net.hocon || "");
  if (!existsSync(netFile)) errors.push(`Declared network file not found: ${net.hocon}`);
  else {
    const netJson = JSON.parse(readFileSync(netFile, "utf8"));
    const agents = Array.isArray(netJson.tools) ? netJson.tools : [];
    if (agents.length < minAgents) errors.push(`Network has ${agents.length} agents; expected at least ${minAgents}`);
    if (!agents.find((a) => a.name === net.front_man)) errors.push(`Network does not define front_man "${net.front_man}"`);
    for (const agent of agents) {
      const down = agent.allow?.to_downstream?.sly_data;
      const up = agent.allow?.to_upstream?.sly_data;
      if (!Array.isArray(down) || !Array.isArray(up) || down.length || up.length) {
        errors.push(`Agent "${agent.name}" must keep sly_data deny-by-default ([])`);
      }
    }
  }
  if (!existsSync(join(dir, "links.json"))) errors.push("Missing links.json");
  for (const file of RUNTIME_FILES) if (!existsSync(join(dir, file))) errors.push(`Missing browser runtime file ${file}`);
  if (baseUrl) {
    const paths = ["/agent-manifest.json", "/.well-known/agent-manifest.json", `/${String(net.hocon || "").replace(/^\.\//, "")}`, "/links.json"];
    for (const path of paths) {
      const target = `${baseUrl.replace(/\/$/, "")}${path}`;
      try {
        const res = await fetch(target, { signal: AbortSignal.timeout(15000) });
        if (res.status !== 200) errors.push(`GET ${target} returned HTTP ${res.status}`);
        if (res.headers.get("access-control-allow-origin") !== "*") errors.push(`GET ${target} missing Access-Control-Allow-Origin: *`);
      } catch (e) {
        errors.push(`GET ${target} failed: ${e.message}`);
      }
    }
  }
  if (production && baseUrl && !baseUrl.startsWith("https://")) errors.push(`Production baseUrl must use HTTPS: ${baseUrl}`);
  return errors;
}

if (process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url))) {
  const args = process.argv.slice(2);
  const site = args.includes("--site") ? args[args.indexOf("--site") + 1] : join(ROOT, "site");
  const url = args.includes("--url") ? args[args.indexOf("--url") + 1] : null;
  const errors = await auditSite({ folder: site, baseUrl: url, production: args.includes("--production"), minAgents: 7 });
  if (errors.length) {
    for (const error of errors) console.error(`FAIL  ${error}`);
    process.exit(1);
  }
  console.log(`PASS  MVP Profile 0.3 audit: ${site}`);
}
