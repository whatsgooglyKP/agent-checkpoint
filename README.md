# Agent Checkpoint

**Discover, verify, then trust.** Agent Checkpoint is an open agentic website that audits other open agentic websites. A person, or another agent, gives it a site URL. Its agent network finds the site's manifest, checks MVP Profile 0.3, tests whether other sites can call it, and looks up known vulnerabilities in the JavaScript the site loads. Safe attack tests run only when the visitor opts in.

Built for Cognizant's Open Agentic Web Challenge. Scores are computed by code. An optional assistant may explain a report with the visitor's own key. The grade never depends on the model.

## Use it

The main screen has one input, the site URL, and one **Check this site** button.

- **Audit Safety Net Switchboard** fills in `https://sns-navigator.onrender.com` and starts a read-only check.
- **Self-audit** checks Agent Checkpoint itself.
- **Also run safe attack tests** is unchecked by default. If it stays unchecked, those probes are skipped and marked not run.
- Pasting a `package.json` or `requirements.txt` is under **More options**.

Results lead with a plain-English grade and a three-line summary, then the detailed findings, the live agent activity, and a downloadable SVG badge.

## Architecture

```mermaid
flowchart LR
  User[Visitor or calling agent] --> UI[Agent Checkpoint page]
  UI --> Discovery[Discovery agent]
  Discovery --> Spec[Spec agent]
  Discovery --> Interop[Interop agent]
  UI -->|consent box| Red[Red-team agent]
  UI --> Supply[Dependency Doctor]
  Spec --> Report[Report agent]
  Interop --> Report
  Red --> Report
  Supply --> Report
  Report --> Card[Report card and badge]
  Supply --> Bridge[CORS bridge]
  Bridge --> Target[Target site HTML]
  Bridge --> KEV[CISA KEV feed]
  Supply --> OSV[OSV.dev]
  Supply --> Deps[deps.dev]
```

The browser runtime runs the published network on the page. The Check button runs the same six agents as deterministic code, so a report does not need an AI key. The assistant can call `audit_site`, `get_last_report` and `get_checkpoint_policy`.

## What each agent does

| Agent | What it does |
| --- | --- |
| Discovery | Fetches `/.well-known/agent-manifest.json`, then `/agent-manifest.json`, then the network JSON named by the manifest. Timeouts and size limits apply. |
| Spec | Validates the manifest, network, `links.json` and sly_data allow lists. Each finding has an id, severity, spec rule and plain-English fix. |
| Interop | Checks HTTPS, CORS on the public agent files, and whether a read-only action-bridge call returns a structured response. |
| Red-team | Only after the consent box. Sends three labeled probes: an undeclared field, an oversized value, and a prompt-injection string. Reports whether the site leaked or echoed them. |
| Dependency Doctor | Reads script URLs, CDN paths, version banners, and `package.json` if the site exposes it. Queries [OSV.dev](https://api.osv.dev/v1/querybatch), optionally [deps.dev](https://docs.deps.dev/api/v3/), and [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog). |
| Report | Writes the grade, the formula, the findings, the SVG badge and an embed snippet. |

### Scoring

Each category starts at 100. Critical findings subtract 40, high 25, medium 12, low 5, info 0, floored at 0.

When safe attack tests run:

`overall = round((discovery×20 + spec×25 + interop×20 + safety×20 + supply×15) / 100)`

When they do not run, safety is left out:

`overall = round((discovery×25 + spec×30 + interop×25 + supply×20) / 100)`

## Safety policy for probes

- Only a URL the visitor entered, or that a calling agent explicitly sent, is audited.
- Safe attack tests run only after the visitor ticks the consent box.
- Other sites that call the shared `audit_site` action get the read-only audit. They cannot turn the probes on.
- The probes are labeled, limited to three requests, spaced about 800 ms apart, and never destructive or flooding.
- Probes call only a declared read action. They never call a write or irreversible action.

## Data sources

- Target site public files and HTML, fetched live.
- [OSV.dev querybatch](https://google.github.io/osv.dev/post-v1-querybatch/) for known package vulnerabilities.
- [deps.dev API](https://docs.deps.dev/api/v3/) for optional package version metadata.
- [CISA Known Exploited Vulnerabilities JSON](https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json).

CISA's feed and most site HTML do not send `Access-Control-Allow-Origin`, so the browser cannot read them directly. The small bridge in `bridge-service/server.mjs` fetches only public URLs, blocks private addresses, caps response size, rate-limits callers, and sends restrictive headers. It stores nothing.

Default tests replay fixtures captured from real responses. Those files are labeled as fixtures. `node tools/e2e.mjs --live` uses the hosted sites and the real APIs.

## Run it on Windows (PowerShell, no WSL)

Needs Node.js 22 or newer.

```powershell
git clone https://github.com/whatsgooglyKP/agent-checkpoint.git
cd agent-checkpoint
node tools/generate.mjs
node tools/serve.mjs
```

Open http://127.0.0.1:8280/. The bridge listens on http://127.0.0.1:8281/.

Checks, in a second PowerShell window:

```powershell
npm test
node tools/check.mjs
npm install
npx playwright install chromium
node tools/e2e.mjs
node tools/e2e.mjs --live
```

macOS and Linux use the same commands.

## How another agentic site can call audit_site

1. Publish your own manifest and network as usual.
2. Load Agent Checkpoint's action bridge at `https://agent-checkpoint-kcsg.onrender.com/bridge/action-bridge.html` after the visitor agrees.
3. Call the read action `audit_site` with `{ "url": "https://the-site-to-audit.example" }`.
4. The shared action never runs safe attack tests. It returns the report card: grade, summary, scores and findings.

A caller can also load the network `https://agent-checkpoint-kcsg.onrender.com/agent_checkpoint`. The front agent is `checkpoint_agent`. sly_data allow lists are empty, so private fields are denied by default.

The live site is `https://agent-checkpoint-kcsg.onrender.com`. The CORS bridge is `https://agent-checkpoint-bridge-kcsg.onrender.com`. If Render assigns a different hostname, update `site.config.json` and run `node tools/generate.mjs --env production` before the next deploy.

## Spec files

- `site/agent-manifest.json` and `site/.well-known/agent-manifest.json`
- `site/agent_checkpoint.hocon` compiled to `site/agent_checkpoint.network.json`
- `site/runtime/` copied from `vendor/agentify-website`
- `site/links.json`
- Action bridge in `site/bridge/`

## License

MIT. See `LICENSE`. `vendor/agentify-website/` keeps the Apache License 2.0.
