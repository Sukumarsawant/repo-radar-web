// Registers Repo Radar Web's operations with the agent runtime.
// agent-manifest.json loads this module through "actions.module". Only the names in
// "actions.agentTools" become model tools, called website_<name>. Each action wraps a
// method of App.page, the same method the page's own form calls.
import { App } from "./script.js";


class SiteActions {
  static registerActions(actions) {
    actions.register(SiteActions.scanAction());
    actions.register(SiteActions.summaryAction());
    actions.register(SiteActions.packageAction());
    actions.register(SiteActions.evidenceAction());
    actions.register(SiteActions.weightsAction());
  }

  static scanAction() {
    return {
      name: "scan_repository",
      description: "Call it only when the visitor asks to scan or check a repository. Scans one public GitHub repository: reads its manifests and lockfiles, checks each exact version against OSV, scores each dependency and writes the report on this page, replacing the previous scan. Reads public data only and writes nothing to GitHub. Takes up to a minute. Returns the same summary as website_get_scan_summary, or ok false with a reason.",
      effect: "write",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["repository"],
        properties: {
          repository: { type: "string", minLength: 3, maxLength: 200, description: "owner/name or https://github.com/owner/name, exactly as the visitor gave it." },
          language: { type: "string", enum: ["en", "mr"], description: "Language of the report shown on the page: en for English, mr for Marathi. Use the visitor's language." },
        },
      },
      execute: (args) => App.page.scan(args.repository, args.language),
    };
  }

  static summaryAction() {
    return {
      name: "get_scan_summary",
      description: "Read the current scan on this page: repository, verdict, risk score, counts, the report's top risks and fix plan with their evidence ids, the 15 riskiest packages and what the scan could not check. Call it before answering about the scan, in each turn that needs it: the visitor can also scan from the page. Status idle means no scan yet.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getState(),
    };
  }

  static packageAction() {
    return {
      name: "get_package",
      description: "Read one dependency from the current scan in full: version, manifest, scope, risk score and its parts, each vulnerability with id, severity, fixed version and evidence id. Use a name from website_get_scan_summary or one the visitor gave.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["name"],
        properties: {
          name: { type: "string", minLength: 1, maxLength: 214, description: "Package name, such as lodash or django." },
          ecosystem: { type: "string", enum: ["PyPI", "npm", "Go", "crates.io", "Maven"], description: "Only when two ecosystems have a package with this name." },
        },
      },
      execute: (args) => App.page.getPackage(args.name, args.ecosystem),
    };
  }

  static evidenceAction() {
    return {
      name: "get_evidence",
      description: "Read one logged tool call of the current scan by its evidence id, such as E4: the tool, its arguments, status and result. Use it when the visitor asks where a line of the report came from.",
      effect: "read",
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["id"],
        properties: { id: { type: "string", description: "Evidence id, such as E4." } },
      },
      execute: (args) => App.page.getEvidence(args.id),
    };
  }

  static weightsAction() {
    return {
      name: "get_scoring_weights",
      description: "Read the named weights behind every package and repository score. Use it to explain how a score was built.",
      effect: "read",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => App.page.getWeights(),
    };
  }
}

export const registerActions = SiteActions.registerActions;
