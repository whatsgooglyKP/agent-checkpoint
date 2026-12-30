// Shared static-host headers for Agent Checkpoint.
// Adapted from Safety Net Switchboard (MIT, Kevin Pinard).
// CORS * stays on the public agent files the spec requires.

export const WORKER_CSP = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";

export const PAGE_CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "script-src 'self'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self' https: http://127.0.0.1:* http://localhost:*",
  "frame-src 'self' https: http://127.0.0.1:* http://localhost:*",
  "worker-src 'self'",
  "child-src 'self' https: http://127.0.0.1:* http://localhost:*",
].join("; ");

export function bridgeCsp() {
  return [
    "default-src 'self'",
    "base-uri 'self'",
    "object-src 'none'",
    "frame-ancestors *",
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data:",
    "connect-src 'self'",
    "worker-src 'self'",
  ].join("; ");
}

export const BASELINE_HEADERS = [
  ["X-Content-Type-Options", "nosniff"],
  ["Referrer-Policy", "strict-origin-when-cross-origin"],
  ["Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()"],
];

export function headerRules(network = "agent_checkpoint") {
  const corsPaths = [
    "/agent-manifest.json",
    `/${network}.network.json`,
    "/links.json",
    "/agent-mcp.json",
    "/.well-known/agent-manifest.json",
    "/.well-known/nsdeploy.json",
    "/.well-known/nsdeploy-agent.json",
    "/badge.svg",
  ];
  const rules = [];
  for (const path of corsPaths) rules.push({ path, name: "Access-Control-Allow-Origin", value: "*" });
  for (const [name, value] of BASELINE_HEADERS) rules.push({ path: "/*", name, value });
  rules.push({ path: "/", name: "Content-Security-Policy", value: PAGE_CSP });
  rules.push({ path: "/index.html", name: "Content-Security-Policy", value: PAGE_CSP });
  rules.push({ path: "/bridge/*", name: "Content-Security-Policy", value: bridgeCsp() });
  rules.push({ path: "/runtime/sandbox-worker.js", name: "Content-Security-Policy", value: WORKER_CSP });
  return rules;
}

export function headersFile(network = "agent_checkpoint") {
  const lines = [];
  let current = null;
  for (const rule of headerRules(network)) {
    if (rule.path !== current) {
      current = rule.path;
      lines.push(current);
    }
    lines.push(`  ${rule.name}: ${rule.value}`);
  }
  return `${lines.join("\n")}\n`;
}

export function renderHeaderYaml(network = "agent_checkpoint", indent = "      ") {
  return headerRules(network)
    .map((rule) => `${indent}- path: ${rule.path}\n${indent}  name: ${rule.name}\n${indent}  value: ${JSON.stringify(rule.value)}`)
    .join("\n");
}
