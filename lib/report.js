// Plain-language report: top five risks and a three-step fix plan, in English or Marathi.
// Built only from tool results; every fact claim lists the tool calls it came from and the
// exact values it states, so trace.js can check it. A port of reporadar/report.py.
import { T, SEV_MR, VERDICT } from "./templates.js";
import { maxVersion } from "./versions.js";

const fmt = (s, v) => s.replace(/\{(\w+)\}/g, (_, k) => String(v[k]));
const claim = (text, kind, evidence, facts) => ({ text, kind, evidence: evidence.filter(Boolean), facts });
const uniq = (xs) => [...new Set(xs.filter(Boolean))];
const join = (items, lang) => (items.length <= 1 ? items.join("") : items.slice(0, -1).join(", ") + T[lang].and + items[items.length - 1]);
const worstOf = (vulns) => [...vulns].sort((a, b) => b.severity - a.severity || (a.id < b.id ? 1 : -1))[0];
export const fixTarget = (p) => maxVersion(p.vulns.map((v) => v.fixed).filter(Boolean));

/** The single most important fact about one package, or null when nothing is wrong with it. */
export function packageLine(p, lang) {
  const t = T[lang], d = p.dep, evDep = [...d.evidence];
  const mal = p.vulns.filter((v) => v.malicious);
  if (mal.length) {
    const v = mal[0];
    return claim(fmt(t.malicious, { name: d.name, version: d.version, vid: v.id }), "fact", [...evDep, v.evidence],
      { package: d.name, ecosystem: d.ecosystem, version: d.version, vuln_id: v.id });
  }
  if (p.vulns.length) {
    const worst = worstOf(p.vulns), target = fixTarget(p);
    const label = lang === "mr" ? (SEV_MR[worst.severity_label] || worst.severity_label) : worst.severity_label;
    const fix = target ? fmt(t.vuln_fix, { fixed: target }) : t.vuln_nofix;
    const facts = { package: d.name, ecosystem: d.ecosystem, version: d.version, vuln_id: worst.id, count: p.vulns.length };
    if (target) facts.fixed = target;
    const tmpl = p.vulns.length === 1 ? t.vuln_one : t.vuln;
    const ev = [...evDep, worst.evidence, ...p.vulns.filter((v) => v.fixed === target).map((v) => v.evidence)];
    return claim(fmt(tmpl, { name: d.name, version: d.version, n: p.vulns.length, vid: worst.id, label, fix }), "fact", uniq(ev), facts);
  }
  if (p.notices.length) {
    const v = p.notices[0];
    return claim(fmt(t.notice, { name: d.name, version: d.version, vid: v.id }), "fact", [...evDep, v.evidence],
      { package: d.name, ecosystem: d.ecosystem, version: d.version, notice_id: v.id });
  }
  if (d.version == null) return claim(fmt(t.unresolved, { name: d.name, manifest: d.manifest }), "fact", evDep, { package: d.name, manifest: d.manifest });
  if (!d.pinned && d.resolution !== "lockfile") {
    return claim(fmt(t.unpinned, { name: d.name, manifest: d.manifest, spec: d.spec }), "fact", evDep,
      { package: d.name, manifest: d.manifest, spec: d.spec });
  }
  return null;
}

export function buildReport(repo, repoMeta, repoEv, packages, repoScore, lang = "en") {
  if (!T[lang]) throw new Error(`unsupported language ${lang}`);
  const t = T[lang];
  const ranked = [...packages].sort((a, b) => b.score - a.score || (a.dep.name < b.dep.name ? -1 : 1));
  const nV = packages.filter((p) => p.vulns.length).length;
  const summary = [claim(fmt(t.summary, { repo, score: repoScore.score, verdict: VERDICT[lang][repoScore.verdict], n: packages.length, v: nV }), "summary", [], {})];
  if (repoMeta && repoMeta.archived) summary.push(claim(fmt(t.repo_archived, { repo }), "fact", [repoEv], { repo, archived: true }));
  else if (repoMeta && repoMeta.days_since_commit > 730) {
    summary.push(claim(fmt(t.repo_stale, { repo, days: repoMeta.days_since_commit }), "fact", [repoEv], { repo, days_since_commit: repoMeta.days_since_commit }));
  }
  const risks = [];
  for (const p of ranked) {
    if (p.score <= 0) break;
    const line = packageLine(p, lang);
    if (line) { line.package = p.dep.name; line.score = Math.round(p.score * 10) / 10; risks.push(line); }
    if (risks.length === 5) break;
  }
  const plan = [];
  const bad = ranked.filter((p) => p.vulns.some((v) => v.malicious)).slice(0, 3);
  if (bad.length) {
    plan.push(claim(fmt(t.plan_remove, { items: join(bad.map((p) => p.dep.name), lang) }), "fact",
      uniq(bad.flatMap((p) => p.vulns.filter((v) => v.malicious).map((v) => v.evidence))), { packages: bad.map((p) => p.dep.name) }));
  }
  const vulnerable = ranked.filter((p) => p.vulns.length && !bad.includes(p));
  const upg = [];
  for (const p of vulnerable) {
    const target = fixTarget(p);
    if (target) upg.push([p, target]);
    if (upg.length === 3) break;
  }
  if (upg.length) {
    const ev = upg.flatMap(([p, f]) => [...p.dep.evidence, ...p.vulns.filter((v) => v.fixed === f).map((v) => v.evidence)]);
    plan.push(claim(fmt(t.plan_upgrade, { items: join(upg.map(([p, f]) => fmt(t.arrow, { name: p.dep.name, fixed: f })), lang) }), "fact",
      uniq(ev), { upgrades: Object.fromEntries(upg.map(([p, f]) => [p.dep.name, f])) }));
  } else if (!bad.length) {
    plan.push(claim(vulnerable.length ? t.vuln_nofix : t.plan_none, "advice", [], {}));
  }
  const loose = packages.filter((p) => p.dep.version == null || (!p.dep.pinned && p.dep.resolution !== "lockfile"));
  if (loose.length) plan.push(claim(fmt(t.plan_pin, { n: loose.length }), "fact", uniq(loose.flatMap((p) => p.dep.evidence)).sort(), { count: loose.length }));
  plan.push(claim(t.plan_ci, "advice", [], {}));
  plan.push(claim(t.plan_bot, "advice", [], {}));
  return { lang, summary, top_risks: risks, fix_plan: plan.slice(0, 3) };
}
