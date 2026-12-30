#!/usr/bin/env node
// Fails when committed production files still point at local addresses or at an
// old Render hostname. Local loopback URLs belong in the local environment only.
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const config = JSON.parse(readFileSync(join(ROOT, "site.config.json"), "utf8"));
const prod = config.environments.production;
const files = [
  "site/config.js",
  "README.md",
  "site/agent-manifest.json",
  "site/.well-known/agent-manifest.json",
  "site/agent_checkpoint.network.json",
  "site/agent_checkpoint.hocon",
  "site/links.json",
];

let bad = 0;
if (prod.site !== "https://agent-checkpoint-kcsg.onrender.com" || prod.bridge !== "https://agent-checkpoint-bridge-kcsg.onrender.com") {
  console.error(`FAIL  site.config.json production URLs are ${prod.site} and ${prod.bridge}`);
  bad += 1;
}
if (/https?:\/\/(localhost|127\.0\.0\.1)/.test(`${prod.site} ${prod.bridge}`)) {
  console.error("FAIL  site.config.json production URLs contain a local address");
  bad += 1;
}

const configJs = readFileSync(join(ROOT, "site/config.js"), "utf8");
if (!configJs.includes(prod.site) || !configJs.includes(prod.bridge)) {
  console.error("FAIL  site/config.js does not use the production site and bridge URLs");
  bad += 1;
}
if (/https?:\/\/(localhost|127\.0\.0\.1)/.test(configJs)) {
  console.error("FAIL  site/config.js contains a local URL");
  bad += 1;
}

for (const file of files) {
  const text = readFileSync(join(ROOT, file), "utf8");
  if (file !== "README.md" && /https?:\/\/(localhost|127\.0\.0\.1)/.test(text)) {
    console.error(`FAIL  ${file} contains a local URL`);
    bad += 1;
  }
  if (/https:\/\/agent-checkpoint\.onrender\.com|https:\/\/agent-checkpoint-bridge\.onrender\.com/.test(text)) {
    console.error(`FAIL  ${file} still names an unsuffixed Render hostname`);
    bad += 1;
  }
}

const readme = readFileSync(join(ROOT, "README.md"), "utf8");
if (!readme.includes(prod.site) || !readme.includes(prod.bridge)) {
  console.error("FAIL  README does not name the production site and bridge URLs");
  bad += 1;
}

if (bad) process.exit(1);
console.log(`PASS  committed production files use ${prod.site} and ${prod.bridge}`);
