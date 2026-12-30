import test from "node:test";
import assert from "node:assert/strict";
import { normalizeSiteUrl, allowedPublicUrl } from "../site/js/guards.js";
import { validateManifest, validateNetwork, validateLinks } from "../site/js/spec-rules.js";
import { extractScriptUrls, librariesFromScriptUrl, parsePackageJson, parseRequirementsTxt } from "../site/js/libraries.js";

test("normalizeSiteUrl accepts https and strips a manifest path", () => {
  assert.equal(normalizeSiteUrl("https://sns-navigator.onrender.com/agent-manifest.json"), "https://sns-navigator.onrender.com");
  assert.throws(() => normalizeSiteUrl("http://example.com"), /https/);
  assert.throws(() => normalizeSiteUrl("https://192.168.1.9"), /Private|https|supported/);
  assert.equal(allowedPublicUrl("http://127.0.0.1:8280/"), true);
});

test("manifest validator requires networks name, front_man and hocon", () => {
  const findings = validateManifest({ networks: [{ name: "x" }] });
  assert.ok(findings.some((item) => item.id.includes("FRONT_MAN") || item.title.includes("front_man")));
  assert.ok(findings.every((item) => item.rule && item.fix && item.severity));
});

test("network validator requires front_man and sly_data allow lists", () => {
  const manifest = { networks: [{ name: "n", front_man: "front", hocon: "./n.network.json" }] };
  const findings = validateNetwork({
    tools: [{ name: "other", function: { description: "x" }, tools: [] }],
  }, manifest);
  assert.ok(findings.some((item) => item.id === "SPEC-FRONT-MAN"));
  assert.ok(findings.some((item) => item.id.startsWith("SPEC-SLY-")));
});

test("links validator wants version 1", () => {
  assert.equal(validateLinks({ version: 1, networks: {} }).length, 0);
  assert.ok(validateLinks({ version: 2, networks: {} }).length);
});

test("library parsers read real lockfile shapes and CDN URLs", () => {
  const libs = parsePackageJson(JSON.stringify({ dependencies: { jquery: "3.4.1" } }));
  assert.deepEqual(libs[0], { name: "jquery", version: "3.4.1", ecosystem: "npm", source: "package.json", evidence: "dependencies" });
  const py = parseRequirementsTxt("requests==2.31.0\n# comment\nflask\n");
  assert.equal(py[0].version, "2.31.0");
  assert.equal(py[1].unresolved, true);
  const urls = extractScriptUrls('<script src="https://cdn.jsdelivr.net/npm/jquery@3.4.1/dist/jquery.min.js"></script>', "https://example.com/");
  assert.equal(librariesFromScriptUrl(urls[0])[0].name, "jquery");
  assert.equal(librariesFromScriptUrl(urls[0])[0].version, "3.4.1");
});
