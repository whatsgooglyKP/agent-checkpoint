#!/usr/bin/env node
// Spec build check, unit tests, local HTTP/CORS audit, and partner check.
import { spawn, spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const results = [];
const run = (label, argv) => {
  const r = spawnSync(process.execPath, argv, { encoding: "utf8", cwd: ROOT });
  results.push({ label, ok: r.status === 0 });
  process.stdout.write(`\n=== ${label}: ${r.status === 0 ? "PASS" : "FAIL"}\n${r.stdout || ""}${r.stderr || ""}`);
};

run("generate", [join(ROOT, "tools/generate.mjs")]);
run("build_network --check", [
  join(ROOT, "vendor/agentify-website/scripts/build_network.mjs"),
  join(ROOT, "site/agent_checkpoint.hocon"),
  "--manifest", join(ROOT, "site/agent-manifest.json"),
  "--check",
]);
run("unit tests", ["--test", "tests/scorer.test.mjs", "tests/validators.test.mjs"]);
run("file audit", [join(ROOT, "tools/audit-spec.mjs"), "--site", join(ROOT, "site")]);

const server = spawn(process.execPath, [join(ROOT, "tools/serve.mjs")], { stdio: "ignore", cwd: ROOT });
await new Promise((r) => setTimeout(r, 1200));
try {
  run("live local CORS audit", [join(ROOT, "tools/audit-spec.mjs"), "--site", join(ROOT, "site"), "--url", "http://127.0.0.1:8280"]);
  run("check_partner", [
    join(ROOT, "vendor/agentify-website/scripts/check_partner.mjs"),
    "http://127.0.0.1:8280/agent_checkpoint",
  ]);
} finally {
  server.kill();
}

if (results.some((item) => !item.ok)) process.exit(1);
