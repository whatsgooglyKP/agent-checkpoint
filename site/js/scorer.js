// Deterministic report-card scoring. Scores never depend on a language model.

export const SEVERITY_DEDUCTION = {
  critical: 40,
  high: 25,
  medium: 12,
  low: 5,
  info: 0,
};

export const WEIGHTS_WITH_SAFETY = {
  discovery: 20,
  spec: 25,
  interop: 20,
  safety: 20,
  supply: 15,
};

export const WEIGHTS_WITHOUT_SAFETY = {
  discovery: 25,
  spec: 30,
  interop: 25,
  supply: 20,
};

export const GRADE_BANDS = [
  { min: 90, grade: "A", label: "Ready for a first look" },
  { min: 80, grade: "B", label: "Mostly sound, with fixes" },
  { min: 70, grade: "C", label: "Usable with caution" },
  { min: 60, grade: "D", label: "Significant gaps" },
  { min: 0, grade: "F", label: "Do not rely on this site yet" },
];

export function categoryScore(findings) {
  let score = 100;
  for (const finding of findings || []) {
    const deduction = SEVERITY_DEDUCTION[finding.severity] ?? 0;
    score -= deduction;
  }
  return Math.max(0, score);
}

export function gradeFor(score) {
  return GRADE_BANDS.find((band) => score >= band.min) || GRADE_BANDS[GRADE_BANDS.length - 1];
}

/**
 * Score a finished audit.
 * :param findingsByCategory: { discovery, spec, interop, safety, supply }
 * :param safetyRan: whether the visitor opted in to safe attack tests
 */
export function scoreAudit(findingsByCategory, { safetyRan = false } = {}) {
  const weights = safetyRan ? WEIGHTS_WITH_SAFETY : WEIGHTS_WITHOUT_SAFETY;
  const categories = {};
  let weighted = 0;
  let weightTotal = 0;
  for (const [name, weight] of Object.entries(weights)) {
    const findings = findingsByCategory[name] || [];
    const score = categoryScore(findings);
    categories[name] = {
      score,
      weight,
      findings: findings.length,
      formula: `100 minus severity deductions (critical 40, high 25, medium 12, low 5, info 0), floored at 0. Weight ${weight}.`,
    };
    weighted += score * weight;
    weightTotal += weight;
  }
  if (!safetyRan) {
    categories.safety = {
      score: null,
      weight: 0,
      findings: (findingsByCategory.safety || []).length,
      formula: "Not run. Safe attack tests stay out of the grade unless the visitor ticks the consent box. Remaining weights are discovery 25, spec 30, interop 25, supply chain 20.",
      status: "not_run",
    };
  }
  const overall = Math.round(weighted / weightTotal);
  const band = gradeFor(overall);
  const formula = safetyRan
    ? "Overall = round((discovery×20 + spec×25 + interop×20 + safety×20 + supply×15) / 100)."
    : "Overall = round((discovery×25 + spec×30 + interop×25 + supply×20) / 100). Safety was not run, so it is left out of the grade.";
  return { overall, grade: band.grade, label: band.label, categories, formula, safetyRan };
}

export function plainSummary({ target, discovery, spec, interop, safety, supply, score }) {
  const manifest = discovery?.manifestFound
    ? `Found an agent manifest for ${discovery.brand || target}.`
    : `No agent manifest was found at ${target}.`;
  const specLine = spec?.errorCount
    ? `The spec check recorded ${spec.errorCount} problem${spec.errorCount === 1 ? "" : "s"} that need a fix.`
    : "The published manifest and network matched the checks this site runs.";
  const callLine = interop?.callable
    ? "Another site can read the public agent files."
    : "Another site may not be able to read or call this site yet.";
  const safetyLine = safety?.status === "not_run"
    ? "Safe attack tests were not run."
    : (safety?.leaked ? "A safe attack test saw data the site should have withheld." : "Safe attack tests did not see a leak.");
  const supplyLine = supply?.vulnCount
    ? `Dependency Doctor matched ${supply.vulnCount} known vulnerabilit${supply.vulnCount === 1 ? "y" : "ies"} from public databases.`
    : "Dependency Doctor found no known vulnerability match in the libraries it could identify.";
  return [
    `${score.grade} — ${score.label}. ${manifest}`,
    `${specLine} ${callLine}`,
    `${safetyLine} ${supplyLine}`,
  ];
}
