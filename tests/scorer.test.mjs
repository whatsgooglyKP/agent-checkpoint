import test from "node:test";
import assert from "node:assert/strict";
import { categoryScore, gradeFor, scoreAudit } from "../site/js/scorer.js";

test("category score deducts by severity and floors at zero", () => {
  assert.equal(categoryScore([]), 100);
  assert.equal(categoryScore([{ severity: "high" }, { severity: "low" }]), 70);
  assert.equal(categoryScore([{ severity: "critical" }, { severity: "critical" }, { severity: "critical" }]), 0);
});

test("grade bands are deterministic", () => {
  assert.equal(gradeFor(90).grade, "A");
  assert.equal(gradeFor(80).grade, "B");
  assert.equal(gradeFor(69).grade, "D");
  assert.equal(gradeFor(10).grade, "F");
});

test("safety is left out of the grade when probes were not run", () => {
  const scored = scoreAudit({
    discovery: [],
    spec: [{ severity: "high" }],
    interop: [],
    safety: [{ severity: "critical" }],
    supply: [],
  }, { safetyRan: false });
  assert.equal(scored.categories.spec.score, 75);
  assert.equal(scored.categories.safety.score, null);
  assert.equal(scored.overall, Math.round((100 * 25 + 75 * 30 + 100 * 25 + 100 * 20) / 100));
  assert.match(scored.formula, /Safety was not run/);
});

test("safety counts when probes ran", () => {
  const scored = scoreAudit({
    discovery: [],
    spec: [],
    interop: [],
    safety: [{ severity: "high" }],
    supply: [],
  }, { safetyRan: true });
  assert.equal(scored.categories.safety.score, 75);
  assert.equal(scored.overall, Math.round((100 * 20 + 100 * 25 + 100 * 20 + 75 * 20 + 100 * 15) / 100));
});
