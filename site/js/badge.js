// SVG conformance badge and a copyable embed snippet. Colors are the report grade only.

const GRADE_FILL = {
  A: "#3b1d6e",
  B: "#3b1d6e",
  C: "#9a4b08",
  D: "#9a4b08",
  F: "#7a1f1f",
};

export function badgeSvg(report) {
  const grade = report.score?.grade || "?";
  const overall = report.score?.overall ?? "";
  const host = (() => { try { return new URL(report.target).host; } catch { return "site"; } })();
  const fill = GRADE_FILL[grade] || "#3b1d6e";
  const label = `Agent Checkpoint ${grade} ${overall}`;
  return `<?xml version="1.0" encoding="UTF-8"?>
<svg xmlns="http://www.w3.org/2000/svg" width="320" height="64" role="img" aria-label="${escapeXml(label)}">
  <rect width="320" height="64" rx="8" fill="${fill}"/>
  <rect x="228" width="92" height="64" rx="8" fill="#e87722"/>
  <text x="16" y="28" fill="#ffffff" font-family="Georgia, serif" font-size="16">Agent Checkpoint</text>
  <text x="16" y="48" fill="#f4efe8" font-family="system-ui, sans-serif" font-size="12">${escapeXml(host)}</text>
  <text x="274" y="40" text-anchor="middle" fill="#1a0b2e" font-family="Georgia, serif" font-size="28">${escapeXml(String(grade))}</text>
</svg>
`;
}

export function embedSnippet(report, checkpointUrl) {
  const configured = typeof window !== "undefined" ? window.CHECKPOINT_SITE : "";
  const base = (checkpointUrl || configured || "").replace(/\/$/, "");
  const target = encodeURIComponent(report.target || "");
  const href = base ? `${base}/?url=${target}` : `/?url=${target}`;
  return `<a href="${href}"><img alt="Agent Checkpoint grade ${report.score?.grade || ""} for ${report.target || ""}" src="${base}/badge.svg"></a>`;
}

function escapeXml(value) {
  return String(value).replace(/[&<>"']/g, (ch) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&apos;" }[ch]));
}
