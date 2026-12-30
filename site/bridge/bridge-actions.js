// Read-only actions Agent Checkpoint shares with other agent sites.
// callerOrigins is "*": both actions only read public audit results, store nothing
// sensitive, and never run safe attack tests. A write would need exact origins.
import { Checkpoint } from "../js/checkpoint.js";

const EVERY_SITE = ["*"];

export function registerActions(actions) {
  actions.register({
    name: "audit_site",
    description: "Run Agent Checkpoint's read-only audit of one public site URL and return the report card. Safe attack tests are never run through this shared action.",
    effect: "read",
    availability: "bridge",
    callerOrigins: EVERY_SITE,
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["url"],
      properties: {
        url: { type: "string", description: "Full https URL of the site to audit." },
      },
    },
    execute: (args) => Checkpoint.auditFromPeer(args),
  });
  actions.register({
    name: "get_last_report",
    description: "Read the latest report card produced in this browser, if any. Changes nothing.",
    effect: "read",
    availability: "bridge",
    callerOrigins: EVERY_SITE,
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
    execute: () => Checkpoint.lastReport(),
  });
}
