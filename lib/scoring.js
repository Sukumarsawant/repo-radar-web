// Risk scoring with named, documented weights. Same weights as reporadar/scoring.py.
export const WEIGHTS = {
  vuln_max_severity: 45, vuln_extra_count: 3, vuln_extra_cap: 15, malicious: 100, archived: 20,
  stale_2y: 15, stale_1y: 8, low_bus_factor: 5, scorecard: 1.5, unpinned: 4, unresolved: 6,
  unmaintained_notice: 15, dev_multiplier: 0.5,
};
export const REPO_WEIGHTS = { max_package: 0.6, mean_top5: 0.4, repo_archived: 25, repo_stale_2y: 15 };
const ABANDONED_DAYS = 730;
const r2 = (x) => Math.round(x * 100) / 100;

/** Score one dependency. :return: {score, components, unknown}. */
export function scorePackage(dep, vulns, notices = [], meta = null, scorecard = null) {
  const w = WEIGHTS, comp = {}, unknown = [];
  if (vulns.length) {
    const top = Math.max(...vulns.map((v) => v.severity));
    comp.vulns = w.vuln_max_severity * top / 10 + Math.min(w.vuln_extra_cap, w.vuln_extra_count * (vulns.length - 1));
  }
  if (vulns.some((v) => v.malicious)) comp.malicious = w.malicious;
  if (notices.length) comp.unmaintained_notice = w.unmaintained_notice;
  if (meta) {
    if (meta.archived) comp.archived = w.archived;
    const d = meta.days_since_commit;
    if (d > 730) comp.stale = w.stale_2y; else if (d > 365) comp.stale = w.stale_1y;
    if (meta.contributors != null && meta.contributors < 3) comp.bus_factor = w.low_bus_factor;
  }
  if (scorecard != null) comp.scorecard = w.scorecard * (10 - scorecard); else unknown.push("scorecard");
  if (dep.version == null) { comp.unresolved = w.unresolved; unknown.push("version"); }
  else if (!dep.pinned && dep.resolution !== "lockfile") comp.unpinned = w.unpinned;
  let total = Math.min(100, Object.values(comp).reduce((a, b) => a + b, 0));
  if (dep.scope === "dev" && !comp.malicious) total *= w.dev_multiplier;
  for (const k of Object.keys(comp)) comp[k] = r2(comp[k]);
  return { score: r2(total), components: comp, unknown };
}

/** Score the repository from its package scores and its own maintenance data. */
export function scoreRepo(packages, repoMeta) {
  const scores = packages.map((p) => p.score).sort((a, b) => b - a);
  const top5 = scores.slice(0, 5);
  const base = REPO_WEIGHTS.max_package * (scores[0] || 0) + REPO_WEIGHTS.mean_top5 * (top5.length ? top5.reduce((a, b) => a + b, 0) / top5.length : 0);
  const extra = {};
  if (repoMeta) {
    if (repoMeta.archived) extra.repo_archived = REPO_WEIGHTS.repo_archived;
    if (repoMeta.days_since_commit > ABANDONED_DAYS) extra.repo_stale = REPO_WEIGHTS.repo_stale_2y;
  }
  const score = Math.min(100, base + Object.values(extra).reduce((a, b) => a + b, 0));
  const vulnerable = packages.some((p) => p.vulns.length > 0);
  const abandoned = !!repoMeta && (!!repoMeta.archived || repoMeta.days_since_commit > ABANDONED_DAYS);
  return {
    score: Math.round(score * 10) / 10, components: { packages: r2(base), ...extra }, vulnerable, abandoned,
    verdict: abandoned ? "abandoned" : vulnerable ? "vulnerable" : "clean",
  };
}
