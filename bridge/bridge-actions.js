// The reads Repo Radar Web shares with other agent sites, through its action bridge.
// They run in a hidden frame on this site's origin, with no page: each scan is fresh and
// returns only public data (a public repository's dependencies and public advisories).
import { scan } from "../lib/scanner.js";
import { summarize } from "../lib/summary.js";
import { WEIGHTS, REPO_WEIGHTS } from "../lib/scoring.js";


class BridgeActions {
  /** Both reads return only public facts, so any agent site may call them. */
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register(BridgeActions.scanAction());
    actions.register(BridgeActions.weightsAction());
  }

  static scanAction() {
    return {
      name: "scan_repository",
      description: "Scan one public GitHub repository and return its supply-chain summary: verdict, risk score, top risks and fix plan with evidence ids, and the riskiest packages. Reads public data only and changes nothing. Takes up to a minute.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["repository"],
        properties: {
          repository: { type: "string", minLength: 3, maxLength: 200, description: "owner/name or https://github.com/owner/name." },
          language: { type: "string", enum: ["en", "mr"], description: "Language of the report text: en or mr." },
        },
      },
      execute: BridgeActions.scanRepository,
    };
  }

  static async scanRepository(args) {
    try {
      const result = await scan(args.repository);
      return { ok: true, ...summarize(result, args.language || "en") };
    } catch (e) {
      return { ok: false, reason: String(e.message || e) };
    }
  }

  static weightsAction() {
    return {
      name: "get_scoring_weights",
      description: "Read the named weights behind every package and repository score. Changes nothing.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => ({ package: { ...WEIGHTS }, repo: { ...REPO_WEIGHTS } }),
    };
  }
}

export const registerActions = BridgeActions.registerActions;
