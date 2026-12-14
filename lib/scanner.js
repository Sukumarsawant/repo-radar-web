// The scan pipeline, run in the visitor's browser:
//   github_meta -> fetch_manifest (per manifest) -> osv_query (one batch) -> scorecard
//   -> score -> report (English and Marathi) -> trace check.
// Read-only: it never writes to GitHub. Every claim cites the tool calls it came from.
import { isManifest, isLockfile, parseManifest } from "./manifests.js";
import { scorePackage, scoreRepo, WEIGHTS, REPO_WEIGHTS } from "./scoring.js";
import { buildReport } from "./report.js";
import { checkReport } from "./trace.js";
import { buildSbom } from "./sbom.js";
import { Http, ToolLog, LIMITS, parseRepoUrl, githubMeta, listTree, readFile, osvQuery, scorecard } from "./tools.js";

const ROOT_MANIFESTS = ["requirements.txt", "package.json", "go.mod", "Cargo.toml", "pom.xml"];
const ROOT_LOCKS = ["package-lock.json", "yarn.lock", "Cargo.lock"];
const SKIP_DIR = /(^|\/)(node_modules|vendor|third_party|test|tests|testdata|examples?|fixtures?|docs?)\//i;
const dirOf = (p) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/") + 1) : "");

/** Choose manifests to read: root first, then shallow paths, skipping vendored and test folders. */
export function pickManifests(paths) {
  const ok = paths.filter((p) => isManifest(p) && !SKIP_DIR.test(p));
  ok.sort((a, b) => a.split("/").length - b.split("/").length || (a < b ? -1 : 1));
  return ok.slice(0, LIMITS.max_files);
}

export async function scan(target, { fetchImpl, now = Date.now(), onStep = () => {} } = {}) {
  const { owner, repo } = parseRepoUrl(target);
  const http = new Http(fetchImpl);
  const log = new ToolLog();
  const errors = [];
  const step = (s) => onStep(s);

  step("github_meta");
  let repoMeta = null, repoEv = null, branch = null, tree = null;
  try {
    [repoEv, repoMeta] = await log.call("github_meta", { repo: `${owner}/${repo}` }, () => githubMeta(http, owner, repo, now));
    branch = repoMeta.default_branch;
  } catch (e) {
    errors.push(`GitHub API unavailable (${e.message}); maintenance data is missing and only root manifests are read.`);
  }

  step("fetch_manifest");
  let manifestPaths = [], lockPaths = [];
  if (branch) {
    try {
      const [, t] = await log.call("list_files", { repo: `${owner}/${repo}`, branch }, () => listTree(http, owner, repo, branch));
      tree = t;
      manifestPaths = pickManifests(t.paths);
      lockPaths = t.paths.filter(isLockfile);
      if (t.truncated) errors.push("The repository tree is very large and GitHub returned only part of it.");
    } catch (e) { errors.push(`Could not list files (${e.message}); reading root manifests only.`); }
  }
  if (!tree) {
    // Fallback without the GitHub API: try the root manifests on main, then master.
    for (const b of branch ? [branch] : ["main", "master"]) {
      const present = [];
      for (const p of [...ROOT_MANIFESTS, ...ROOT_LOCKS]) {
        try { await readFile(http, owner, repo, b, p); present.push(p); } catch { /* not there */ }
      }
      if (present.length) { branch = b; manifestPaths = present.filter(isManifest); lockPaths = present.filter(isLockfile); break; }
    }
  }
  if (!branch || !manifestPaths.length) {
    return finish({ owner, repo, branch, repoMeta, repoEv, deps: [], log, errors: [...errors, "No supported manifest was found (requirements.txt, package.json, go.mod, Cargo.toml, pom.xml)."], now });
  }

  const deps = [];
  for (const path of manifestPaths) {
    const siblings = {};
    try {
      const [ev] = await log.call("fetch_manifest", { repo: `${owner}/${repo}`, branch, path }, async () => {
        const text = await readFile(http, owner, repo, branch, path);
        for (const lp of lockPaths.filter((l) => dirOf(l) === dirOf(path))) {
          siblings[lp.slice(dirOf(lp).length)] = await readFile(http, owner, repo, branch, lp);
        }
        const parsed = parseManifest(path, text, siblings);
        return { path, lockfiles: Object.keys(siblings), dependencies: parsed };
      });
      for (const d of log.calls[ev].result.dependencies) deps.push({ ...d, evidence: [ev] });
    } catch (e) { errors.push(`Could not read ${path} (${e.message}).`); }
  }
  // One entry per ecosystem, name, version and scope: the first manifest that declares it wins.
  const seen = new Set(), unique = [];
  for (const d of deps) {
    const k = `${d.ecosystem}|${d.name}|${d.version}|${d.scope}`;
    if (!seen.has(k)) { seen.add(k); unique.push(d); }
  }
  return finish({ owner, repo, branch, repoMeta, repoEv, deps: unique, log, errors, http, step, now });
}

async function finish({ owner, repo, branch, repoMeta, repoEv, deps, log, errors, http, step = () => {}, now }) {
  const vulnsByIdx = deps.map(() => []);
  const queries = deps.map((d, i) => ({ i, ecosystem: d.ecosystem, name: d.name, version: d.version })).filter((q) => q.version);
  let osvBackend = null;
  if (queries.length && http) {
    step("osv_query");
    try {
      const [ev, out] = await log.call("osv_query", { queries: queries.map(({ ecosystem, name, version }) => ({ ecosystem, name, version })) },
        () => osvQuery(http, queries));
      osvBackend = out.backend;
      if (out.details_skipped) errors.push(`${out.details_skipped} advisories were not fetched because of the per-scan limit of ${LIMITS.max_vuln_details}.`);
      queries.forEach((q, j) => { vulnsByIdx[q.i] = (out.results[j] || []).map((v) => ({ ...v, evidence: ev })); });
    } catch (e) { errors.push(`OSV query failed (${e.message}); vulnerabilities are unknown for this scan.`); }
  }
  let repoScorecard = null, scEv = null;
  if (http) {
    step("scorecard");
    try { [scEv, repoScorecard] = await log.call("scorecard", { repo: `github.com/${owner}/${repo}` }, () => scorecard(http, owner, repo)); }
    catch (e) { errors.push(`Scorecard unavailable (${e.message}).`); }
  }
  step("score");
  const packages = deps.map((dep, i) => {
    const all = vulnsByIdx[i];
    const vulns = all.filter((v) => !v.informational), notices = all.filter((v) => v.informational);
    const s = scorePackage(dep, vulns, notices, null, null);
    return { dep, vulns, notices, ...s };
  });
  const repoScore = scoreRepo(packages, repoMeta);
  const full = `${owner}/${repo}`;
  const report = {};
  for (const lang of ["en", "mr"]) report[lang] = buildReport(full, repoMeta, repoEv, packages, repoScore, lang);
  const calls = log.calls;
  const trace = { en: checkReport(report.en, calls), mr: checkReport(report.mr, calls) };
  const at = new Date(now).toISOString();
  return {
    repo: full, branch, scanned_at: at, osv_backend: osvBackend, repo_meta: repoMeta,
    scorecard: repoScorecard ? { ...repoScorecard, evidence: scEv } : null,
    repo_score: repoScore, packages, report, trace, errors, tool_calls: log.list(),
    sbom: buildSbom(full, packages, at), weights: { package: WEIGHTS, repo: REPO_WEIGHTS },
  };
}
