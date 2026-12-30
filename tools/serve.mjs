#!/usr/bin/env node
// Serves the Agent Checkpoint site and the CORS bridge on local ports.
// Works on Windows. Stop with Ctrl+C.
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { startHeaderServer } from "./serve-headers.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const config = JSON.parse(readFileSync(join(ROOT, "site.config.json"), "utf8"));
const siteUrl = new URL(config.environments.local.site);
const bridgeUrl = new URL(config.environments.local.bridge);

const site = await startHeaderServer({ folder: join(ROOT, "site"), host: "127.0.0.1", port: Number(siteUrl.port) });
const bridge = spawn(process.execPath, [join(ROOT, "bridge-service/server.mjs")], {
  stdio: "inherit",
  env: { ...process.env, PORT: bridgeUrl.port, HOST: "127.0.0.1" },
});
console.log(`Open ${config.environments.local.site}/`);
console.log(`Bridge ${config.environments.local.bridge}/`);

const stop = () => {
  site.close();
  bridge.kill();
  process.exit(0);
};
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
