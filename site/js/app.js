// Main page: one URL, one Check button, live agent activity, report card.
import { Checkpoint } from "./checkpoint.js";
import { normalizeSiteUrl } from "./guards.js";

const AGENTS = [
  ["checkpoint_agent", "Checkpoint"],
  ["discovery_agent", "Discovery"],
  ["spec_agent", "Spec"],
  ["interop_agent", "Interop"],
  ["redteam_agent", "Red-team"],
  ["supply_chain_agent", "Dependency Doctor"],
  ["report_agent", "Report"],
];

const form = document.querySelector("#audit-form");
const urlInput = document.querySelector("#site-url");
const consent = document.querySelector("#safety-consent");
const status = document.querySelector("#form-status");
const reportRoot = document.querySelector("#report");
const timeline = document.querySelector("#agent-timeline");
const live = document.querySelector("#activity-live");
const hero = document.querySelector("#hero");

function setStatus(text, kind = "status") {
  status.textContent = text;
  status.dataset.kind = kind;
}

function addActivity(agent, message) {
  const item = document.createElement("li");
  item.dataset.agent = agent;
  const name = AGENTS.find(([id]) => id === agent)?.[1] || agent;
  item.innerHTML = `<strong></strong> <span></span>`;
  item.querySelector("strong").textContent = name;
  item.querySelector("span").textContent = message;
  timeline.append(item);
  live.textContent = `${name}: ${message}`;
  item.scrollIntoView({ block: "nearest" });
}

function renderReport(report) {
  hero.hidden = true;
  reportRoot.hidden = false;
  reportRoot.replaceChildren();

  const grade = document.createElement("section");
  grade.className = "grade-card";
  grade.setAttribute("aria-labelledby", "grade-heading");
  grade.innerHTML = `<p class="eyebrow">Report card</p><h2 id="grade-heading"></h2><p class="grade-label"></p><ol class="summary"></ol><p class="formula"></p>`;
  grade.querySelector("h2").textContent = `${report.score.grade} · ${report.score.overall}`;
  grade.querySelector(".grade-label").textContent = `${report.score.label} for ${report.target}`;
  for (const line of report.summary) {
    const li = document.createElement("li");
    li.textContent = line;
    grade.querySelector(".summary").append(li);
  }
  grade.querySelector(".formula").textContent = report.score.formula;
  reportRoot.append(grade);

  const scores = document.createElement("section");
  scores.innerHTML = `<h3>Category scores</h3><dl class="score-grid"></dl>`;
  for (const [name, category] of Object.entries(report.score.categories)) {
    const dt = document.createElement("dt");
    dt.textContent = name;
    const dd = document.createElement("dd");
    dd.textContent = category.score == null ? "Not run" : `${category.score} · weight ${category.weight}`;
    scores.querySelector("dl").append(dt, dd);
  }
  reportRoot.append(scores);

  reportRoot.append(sectionFindings("Discovery", report.findings.filter((f) => f.category === "discovery"), report.discovery));
  reportRoot.append(sectionFindings("Spec", report.findings.filter((f) => f.category === "spec")));
  reportRoot.append(sectionFindings("Interop", report.findings.filter((f) => f.category === "interop"), report.interop));
  const safety = sectionFindings("Red-team", report.findings.filter((f) => f.category === "safety"), report.safety);
  safety.id = "redteam-section";
  reportRoot.append(safety);
  const supply = sectionFindings("Supply chain", report.findings.filter((f) => f.category === "supply"), {
    libraries: report.supply.libraries,
    vulns: report.supply.vulns,
    kev: report.supply.kev,
    sources: report.supply.sources,
  });
  supply.id = "supply-section";
  reportRoot.append(supply);

  const badge = document.createElement("section");
  badge.id = "badge-section";
  badge.innerHTML = `<h3>Conformance badge</h3><div class="badge-preview"></div><label>Embed snippet<textarea readonly rows="3"></textarea></label><p><button type="button" class="secondary" id="download-badge">Download badge</button></p>`;
  badge.querySelector(".badge-preview").innerHTML = report.badgeSvg;
  badge.querySelector("textarea").value = report.embed;
  badge.querySelector("#download-badge").addEventListener("click", () => {
    const blob = new Blob([report.badgeSvg], { type: "image/svg+xml" });
    const link = document.createElement("a");
    link.href = URL.createObjectURL(blob);
    link.download = "agent-checkpoint-badge.svg";
    link.click();
    URL.revokeObjectURL(link.href);
  });
  reportRoot.append(badge);
  grade.querySelector("h2").focus?.();
}

function sectionFindings(title, findings, extra) {
  const section = document.createElement("section");
  section.className = "findings";
  const h = document.createElement("h3");
  h.textContent = title;
  section.append(h);
  if (extra) {
    const pre = document.createElement("pre");
    pre.tabIndex = 0;
    pre.textContent = JSON.stringify(extra, null, 2);
    const details = document.createElement("details");
    details.append(Object.assign(document.createElement("summary"), { textContent: `${title} evidence` }), pre);
    section.append(details);
  }
  if (!findings.length) {
    const p = document.createElement("p");
    p.textContent = "No findings in this category.";
    section.append(p);
    return section;
  }
  const list = document.createElement("ol");
  for (const finding of findings) {
    const li = document.createElement("li");
    li.dataset.severity = finding.severity;
    li.innerHTML = `<p class="finding-id"></p><p class="finding-title"></p><p class="finding-rule"></p><p class="finding-fix"></p>`;
    li.querySelector(".finding-id").textContent = `${finding.id} · ${finding.severity}`;
    li.querySelector(".finding-title").textContent = finding.title;
    li.querySelector(".finding-rule").textContent = finding.rule;
    li.querySelector(".finding-fix").textContent = finding.fix;
    list.append(li);
  }
  section.append(list);
  return section;
}

async function startAudit(rawUrl) {
  let url;
  try { url = normalizeSiteUrl(rawUrl); }
  catch (error) {
    setStatus(error.message, "error");
    urlInput.focus();
    return;
  }
  urlInput.value = url;
  timeline.replaceChildren();
  reportRoot.hidden = true;
  setStatus("Checking this site…");
  form.querySelector("button[type=submit]").disabled = true;
  try {
    const pasted = {
      packageJson: document.querySelector("#paste-package").value,
      requirements: document.querySelector("#paste-requirements").value,
    };
    const report = await Checkpoint.auditFromPage({
      url,
      consent: consent.checked,
      pasted,
      activity: addActivity,
    });
    renderReport(report);
    setStatus(`Finished. Grade ${report.score.grade}.`);
  } catch (error) {
    setStatus(error.message || "The audit could not finish.", "error");
    addActivity("checkpoint_agent", error.message || "The audit could not finish.");
  } finally {
    form.querySelector("button[type=submit]").disabled = false;
  }
}

form.addEventListener("submit", (event) => {
  event.preventDefault();
  startAudit(urlInput.value);
});

document.querySelector("#example-sns").addEventListener("click", () => {
  urlInput.value = "https://sns-navigator.onrender.com";
  startAudit(urlInput.value);
});

document.querySelector("#self-audit").addEventListener("click", () => {
  urlInput.value = location.origin;
  startAudit(urlInput.value);
});

const params = new URLSearchParams(location.search);
if (params.get("url")) urlInput.value = params.get("url");

Checkpoint.onChange((event) => {
  if (event.type === "report" && event.report && reportRoot.hidden) renderReport(event.report);
});
