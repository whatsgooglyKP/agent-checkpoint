// Page state shared by the UI, the local assistant actions, and the action bridge.
import { runAudit } from "./audit.js";
import { normalizeSiteUrl } from "./guards.js";

const listeners = new Set();

export const Checkpoint = {
  report: null,
  running: false,

  onChange(fn) {
    listeners.add(fn);
    return () => listeners.delete(fn);
  },

  emit(event) {
    for (const fn of listeners) fn(event);
  },

  lastReport() {
    if (!this.report) return { ok: false, reason: "No audit has been run in this browser yet." };
    return { ok: true, report: publicReport(this.report) };
  },

  policy() {
    return {
      ok: true,
      policy: [
        "Agent Checkpoint audits only a URL the visitor or calling agent explicitly provides.",
        "Read-only checks need only that URL.",
        "Safe attack tests run only after the visitor ticks the consent box on this page.",
        "Shared audit_site calls from other sites never run attack tests.",
        "Probes are labeled, limited to three requests, rate-limited, and never destructive or flooding.",
        "Scores are computed by code. A language model may explain a report and never changes a score.",
      ],
    };
  },

  async auditFromPage({ url, consent, pasted, activity }) {
    this.running = true;
    this.emit({ type: "start", url });
    try {
      const report = await runAudit({
        url,
        consent,
        pasted,
        activity,
        selfUrl: typeof location !== "undefined" ? location.origin : null,
      });
      this.report = report;
      this.emit({ type: "report", report });
      return report;
    } finally {
      this.running = false;
    }
  },

  async auditFromPeer(args) {
    const url = normalizeSiteUrl(args?.url);
    const report = await runAudit({
      url,
      consent: false,
      pasted: {},
      activity: () => {},
      selfUrl: typeof location !== "undefined" ? location.origin : null,
    });
    this.report = report;
    this.emit({ type: "report", report });
    return { ok: true, report: publicReport(report) };
  },
};

function publicReport(report) {
  return {
    target: report.target,
    grade: report.score.grade,
    overall: report.score.overall,
    label: report.score.label,
    summary: report.summary,
    formula: report.score.formula,
    categories: report.score.categories,
    findings: report.findings,
    safety: report.safety.status,
    discovery: report.discovery,
    interop: report.interop,
    supply: {
      libraries: report.supply.libraries,
      vulns: report.supply.vulns,
      kev: report.supply.kev,
    },
  };
}
