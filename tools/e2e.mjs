#!/usr/bin/env node
// Browser test of the main flow and the self-audit.
// Default runs use labeled fixtures captured from real public responses.
// --live uses the hosted Safety Net sites and the real OSV/CISA/deps.dev endpoints.
import { spawn } from "node:child_process";
import { mkdirSync, readFileSync, existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import assert from "node:assert/strict";
import { chromium } from "playwright";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const LIVE = process.argv.includes("--live");
const SHOTS = resolve(process.argv.includes("--shots") ? process.argv[process.argv.indexOf("--shots") + 1] : join(ROOT, "screenshots"));
mkdirSync(SHOTS, { recursive: true });

function fixture(name) {
  const path = join(ROOT, "fixtures", name);
  if (!existsSync(path)) throw new Error(`Missing fixture ${name}. Run node tools/capture-fixtures.mjs`);
  return JSON.parse(readFileSync(path, "utf8"));
}

async function installFixtures(context) {
  const files = {
    "https://sns-navigator.onrender.com/agent-manifest.json": "sns-navigator-manifest.json",
    "https://sns-navigator.onrender.com/.well-known/agent-manifest.json": "sns-navigator-well-known-manifest.json",
    "https://sns-navigator.onrender.com/safety_net_navigator.network.json": "sns-navigator-network.json",
    "https://sns-navigator.onrender.com/links.json": "sns-navigator-links.json",
    "https://sns-navigator.onrender.com/": "sns-navigator-home.json",
  };
  await context.route("**/*", async (route) => {
    const url = route.request().url();
    if (url.startsWith("http://127.0.0.1:") || url.startsWith("http://localhost:")) return route.continue();
    const key = url.split("?")[0];
    if (files[key]) {
      const saved = fixture(files[key]);
      return route.fulfill({ status: saved.status, headers: saved.headers, body: saved.body });
    }
    if (key.startsWith("https://api.osv.dev/")) {
      const saved = fixture("osv-empty-or-real.json");
      return route.fulfill({ status: saved.status, headers: { "content-type": "application/json", "access-control-allow-origin": "*" }, body: saved.body });
    }
    if (key.includes("known_exploited_vulnerabilities.json") || key.endsWith("/kev")) {
      const saved = fixture("cisa-kev-meta.json");
      return route.fulfill({ status: 200, headers: { "content-type": "application/json", "access-control-allow-origin": "*" }, body: saved.body });
    }
    if (key.startsWith("https://api.deps.dev/")) return route.fulfill({ status: 404, body: "{}" });
    if (key.startsWith("https://sns-navigator.onrender.com/")) {
      return route.fulfill({ status: 404, headers: { "access-control-allow-origin": "*" }, body: "Not found" });
    }
    return route.continue();
  });
}

const server = spawn(process.execPath, [join(ROOT, "tools/serve.mjs")], { stdio: "ignore", cwd: ROOT });
await new Promise((r) => setTimeout(r, 1500));
const browser = await chromium.launch();
let failed = false;
try {
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  if (!LIVE) await installFixtures(context);
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (error) => errors.push(error.message));
  await page.goto("http://127.0.0.1:8280/");
  await page.waitForSelector("#site-url");
  assert.equal(await page.locator("#audit-form input[required]").count(), 1);
  assert.equal(await page.locator("#safety-consent").isChecked(), false);
  await page.screenshot({ path: join(SHOTS, "01-hero.png"), fullPage: true });

  await page.click("#self-audit");
  await page.waitForSelector("#report:not([hidden])", { timeout: 60000 });
  const selfText = await page.locator("#report").innerText();
  assert.match(selfText, /report card/i);
  assert.match(selfText, /Safe attack tests were not run/);
  await page.screenshot({ path: join(SHOTS, "02-self-audit.png"), fullPage: true });

  await page.fill("#site-url", "https://sns-navigator.onrender.com");
  await page.click("#check-button");
  await page.waitForFunction(() => document.querySelector("#form-status")?.textContent?.startsWith("Finished"), null, { timeout: 90000 });
  const reportText = await page.locator("#report").innerText();
  assert.match(reportText, /Safety Net|sns-navigator|agent manifest/i);
  assert.match(reportText, /report card/i);
  assert.equal(await page.locator("#safety-consent").isChecked(), false);
  await page.locator("#agent-panel").screenshot({ path: join(SHOTS, "03-activity.png") });
  await page.locator("#report").screenshot({ path: join(SHOTS, "04-report.png") });
  await page.locator("#redteam-section").screenshot({ path: join(SHOTS, "05-redteam.png") });
  await page.locator("#supply-section").screenshot({ path: join(SHOTS, "06-supply.png") });
  await page.locator("#badge-section").screenshot({ path: join(SHOTS, "07-badge.png") });
  assert.equal(errors.length, 0, errors.join("\n"));
  console.log(LIVE ? "E2E live PASS" : "E2E fixture PASS");
} catch (error) {
  failed = true;
  console.error(error);
} finally {
  await browser.close();
  server.kill();
}
process.exit(failed ? 1 : 0);
