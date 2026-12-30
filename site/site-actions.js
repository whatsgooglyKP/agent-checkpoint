// Local actions for the Agent Checkpoint assistant.
import { Checkpoint } from "./js/checkpoint.js";
import { normalizeSiteUrl } from "./js/guards.js";

export function registerActions(actions) {
  actions.register({
    name: "audit_site",
    description: "Run a read-only audit of one site URL the visitor named. Safe attack tests never run from this action. Returns the report card.",
    effect: "read",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: { url: { type: "string", description: "Full https URL of the site to audit." } },
    },
    execute: async (args) => {
      const url = normalizeSiteUrl(args?.url);
      if (new URL(url).origin !== location.origin) {
        const allowed = window.confirm(`Agent Checkpoint will read public files from ${new URL(url).origin}. Continue?`);
        if (!allowed) return { ok: false, reason: "The visitor declined the audit." };
      }
      return Checkpoint.auditFromPeer({ url });
    },
  });
  actions.register({
    name: "get_last_report",
    description: "Read the latest report card on this page. Changes nothing.",
    effect: "read",
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
    execute: () => Checkpoint.lastReport(),
  });
  actions.register({
    name: "get_checkpoint_policy",
    description: "Read Agent Checkpoint's safety policy for audits and probes. Changes nothing.",
    effect: "read",
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
    execute: () => Checkpoint.policy(),
  });
}
