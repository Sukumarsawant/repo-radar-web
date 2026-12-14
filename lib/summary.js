// The compact, plain-JSON summary of one scan that the assistant reads.
export function summarize(r, lang = "en") {
  const rep = r.report[lang];
  const ranked = [...r.packages].sort((a, b) => b.score - a.score);
  return {
    repository: r.repo, branch: r.branch, scanned_at: r.scanned_at, osv_source: r.osv_backend,
    verdict: r.repo_score.verdict, repo_score: r.repo_score.score, score_components: r.repo_score.components,
    dependency_count: r.packages.length, vulnerable_count: r.packages.filter((p) => p.vulns.length).length,
    repo_meta: r.repo_meta && { archived: r.repo_meta.archived, days_since_commit: r.repo_meta.days_since_commit, contributors: r.repo_meta.contributors, open_issues: r.repo_meta.open_issues, stars: r.repo_meta.stars },
    scorecard: r.scorecard && r.scorecard.score,
    summary: rep.summary.map((c) => c.text),
    top_risks: rep.top_risks.map((c) => ({ package: c.package, score: c.score, text: c.text, evidence: c.evidence })),
    fix_plan: rep.fix_plan.map((c) => ({ text: c.text, evidence: c.evidence })),
    claims_traced: `${r.trace[lang].traceable} of ${r.trace[lang].fact_claims}`,
    packages: ranked.slice(0, 15).map((p) => ({ name: p.dep.name, ecosystem: p.dep.ecosystem, version: p.dep.version, scope: p.dep.scope, score: p.score, vulnerabilities: p.vulns.length })),
    more_packages: Math.max(0, ranked.length - 15),
    tool_calls: r.tool_calls.length, errors: r.errors,
  };
}
