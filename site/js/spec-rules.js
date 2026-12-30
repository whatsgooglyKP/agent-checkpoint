// Spec checks for Worldwide Agentic Web MVP Profile 0.3.
// Each finding has an id, severity, the spec rule, and a plain-English fix.

function finding(id, severity, rule, title, fix, evidence = null) {
  return { id, category: "spec", severity, rule, title, fix, evidence };
}

export function validateManifest(manifest, { manifestUrl = "" } = {}) {
  const findings = [];
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    findings.push(finding("SPEC-MANIFEST-OBJECT", "critical", "MVP Profile 0.3 §3.3", "The manifest is not a JSON object.", "Publish agent-manifest.json as a JSON object with a networks list.", manifestUrl));
    return findings;
  }
  if (!Array.isArray(manifest.networks) || manifest.networks.length === 0) {
    findings.push(finding("SPEC-MANIFEST-NETWORKS", "critical", "MVP Profile 0.3 §3.3", "The manifest does not list any networks.", "Add a networks array with at least one entry that has name, front_man and hocon."));
    return findings;
  }
  manifest.networks.forEach((net, index) => {
    for (const key of ["name", "front_man", "hocon"]) {
      if (!net || typeof net[key] !== "string" || !net[key].trim()) {
        findings.push(finding(`SPEC-MANIFEST-${key.toUpperCase()}-${index}`, "critical", "MVP Profile 0.3 §3.3", `Network ${index} is missing ${key}.`, `Give every networks[] entry a string ${key}.`));
      }
    }
  });
  if (!manifest.llm_router || typeof manifest.llm_router !== "object") {
    findings.push(finding("SPEC-MANIFEST-ROUTER", "high", "MVP Profile 0.3 §3.3 and §4", "The manifest has no llm_router metadata.", "Publish llm_router.base_url as the site's default HTTPS model router."));
  } else if (typeof manifest.llm_router.base_url !== "string" || !/^https:\/\//.test(manifest.llm_router.base_url)) {
    findings.push(finding("SPEC-MANIFEST-ROUTER-URL", "high", "MVP Profile 0.3 §4", "llm_router.base_url is missing or is not HTTPS.", "Set llm_router.base_url to an https:// router URL."));
  }
  if (!manifest.peer_policy || !["closed", "open"].includes(manifest.peer_policy.mode)) {
    findings.push(finding("SPEC-MANIFEST-PEER-POLICY", "medium", "MVP Profile 0.3 §3.3", "peer_policy.mode is missing or not closed/open.", "Set peer_policy.mode to \"closed\" or \"open\" and list allowed_peers."));
  }
  if (manifest.allowed_peers !== undefined && !Array.isArray(manifest.allowed_peers)) {
    findings.push(finding("SPEC-MANIFEST-PEERS", "medium", "MVP Profile 0.3 §3.3", "allowed_peers is present but is not an array.", "Publish allowed_peers as an array of origins."));
  }
  return findings;
}

export function validateNetwork(network, manifest) {
  const findings = [];
  if (!network || typeof network !== "object") {
    findings.push(finding("SPEC-NETWORK-OBJECT", "critical", "MVP Profile 0.3 §2 and §3.3", "The network file is not a JSON object.", "Publish a resolved network JSON object with a tools array of agents."));
    return findings;
  }
  const agents = Array.isArray(network.tools) ? network.tools : null;
  if (!agents) {
    findings.push(finding("SPEC-NETWORK-TOOLS", "critical", "MVP Profile 0.3 §2.1", "The network has no tools array of agents.", "Publish the agents in the network's tools array."));
    return findings;
  }
  if (agents.length < 1) {
    findings.push(finding("SPEC-NETWORK-EMPTY", "critical", "MVP Profile 0.3 §2.1", "The network declares no agents.", "Add at least one agent with a unique name."));
  }
  const names = new Set();
  for (const agent of agents) {
    if (!agent || typeof agent.name !== "string" || !agent.name.trim()) {
      findings.push(finding("SPEC-AGENT-NAME", "critical", "MVP Profile 0.3 §2.1", "An agent is missing a name.", "Give every agent a unique name."));
      continue;
    }
    if (names.has(agent.name)) {
      findings.push(finding(`SPEC-AGENT-DUP-${agent.name}`, "high", "MVP Profile 0.3 §2.1", `Agent name ${agent.name} is used more than once.`, "Give each agent a unique name within the network."));
    }
    names.add(agent.name);
    if (!agent.function?.description) {
      findings.push(finding(`SPEC-AGENT-DESC-${agent.name}`, "high", "MVP Profile 0.3 §2.1", `Agent ${agent.name} has no function.description.`, "Add function.description so callers know what the agent does."));
    }
    if (agent.instructions !== undefined && typeof agent.instructions !== "string") {
      findings.push(finding(`SPEC-AGENT-INSTR-${agent.name}`, "medium", "MVP Profile 0.3 §2.1", `Agent ${agent.name} has instructions that are not text.`, "Publish instructions as a string."));
    }
    if (!Array.isArray(agent.tools)) {
      findings.push(finding(`SPEC-AGENT-TOOLS-${agent.name}`, "medium", "MVP Profile 0.3 §2.1", `Agent ${agent.name} has no tools list.`, "Publish tools as an array. Use [] when the agent calls nothing downstream."));
    }
    const down = agent.allow?.to_downstream?.sly_data;
    const up = agent.allow?.to_upstream?.sly_data;
    if (!Array.isArray(down) || !Array.isArray(up)) {
      findings.push(finding(`SPEC-SLY-${agent.name}`, "high", "MVP Profile 0.3 §2.1 and §5", `Agent ${agent.name} does not declare sly_data allow lists.`, "Add allow.to_downstream.sly_data and allow.to_upstream.sly_data. Use [] to deny every private field by default."));
    }
  }
  const front = manifest?.networks?.[0]?.front_man;
  if (front && !names.has(front)) {
    findings.push(finding("SPEC-FRONT-MAN", "critical", "MVP Profile 0.3 §1.2 and §3.2", `The manifest front_man "${front}" is not an agent in the network.`, "Set front_man to the name of an agent in the network tools list."));
  }
  if (network.metadata && typeof network.metadata !== "object") {
    findings.push(finding("SPEC-NETWORK-META", "low", "MVP Profile 0.3 §2.1", "Network metadata is present but is not an object.", "Publish metadata as an object with a description."));
  }
  return findings;
}

export function validateLinks(links) {
  const findings = [];
  if (links == null) {
    findings.push(finding("SPEC-LINKS-MISSING", "medium", "MVP Profile 0.3 §3.3", "links.json was not found.", "Publish links.json with version 1 and a networks object, even if the map is empty."));
    return findings;
  }
  if (links.version !== 1 || typeof links.networks !== "object" || links.networks === null) {
    findings.push(finding("SPEC-LINKS-SHAPE", "medium", "MVP Profile 0.3 §3.3", "links.json is not version 1 with a networks object.", "Publish { \"version\": 1, \"networks\": { ... } }."));
  }
  return findings;
}

export function scanPublishedSecrets(text, label) {
  const findings = [];
  if (!text) return findings;
  if (/(api[_-]?key|secret|password)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}/i.test(text)) {
    findings.push(finding("SPEC-SECRET-SHAPE", "high", "MVP Profile 0.3 §4", `${label} looks like it contains a credential.`, "Remove secrets from public manifests, networks and pages. Visitor keys stay in the browser."));
  }
  return findings;
}
