// Severity of an OSV record. A port of reporadar/cvss.py (FIRST CVSS 3.1, section 7).
const W = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 }, AC: { L: 0.77, H: 0.44 }, UI: { N: 0.85, R: 0.62 },
  C: { H: 0.56, L: 0.22, N: 0 }, I: { H: 0.56, L: 0.22, N: 0 }, A: { H: 0.56, L: 0.22, N: 0 },
};
const PR = { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } };
const roundup = (x) => { const i = Math.round(x * 100000); return i % 10000 === 0 ? i / 100000 : (Math.floor(i / 10000) + 1) / 10; };

export function cvss3BaseScore(vector) {
  if (!vector || !vector.startsWith("CVSS:3")) return null;
  const m = Object.fromEntries(vector.split("/").slice(1).map((p) => p.split(":")));
  const s = m.S;
  const vals = [W.C[m.C], W.I[m.I], W.A[m.A], W.AV[m.AV], W.AC[m.AC], PR[s] && PR[s][m.PR], W.UI[m.UI]];
  if (vals.some((v) => v === undefined)) return null;
  const iss = 1 - (1 - W.C[m.C]) * (1 - W.I[m.I]) * (1 - W.A[m.A]);
  const impact = s === "U" ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15;
  const expl = 8.22 * W.AV[m.AV] * W.AC[m.AC] * PR[s][m.PR] * W.UI[m.UI];
  if (impact <= 0) return 0;
  return s === "U" ? roundup(Math.min(impact + expl, 10)) : roundup(Math.min(1.08 * (impact + expl), 10));
}

const LABEL_SCORE = { CRITICAL: 9.5, HIGH: 8.0, MODERATE: 5.5, MEDIUM: 5.5, LOW: 2.5 };
export const labelFor = (s) => (s >= 9 ? "CRITICAL" : s >= 7 ? "HIGH" : s >= 4 ? "MEDIUM" : s > 0 ? "LOW" : "UNKNOWN");

/** Best available severity: a CVSS v3 vector, else the advisory's own label, else a documented default. */
export function severityOf(osv) {
  for (const sev of osv.severity || []) {
    if (sev.type === "CVSS_V3") {
      const s = cvss3BaseScore(sev.score || "");
      if (s !== null) return [s, labelFor(s)];
    }
  }
  const labels = [(osv.database_specific || {}).severity];
  for (const a of osv.affected || []) labels.push((a.ecosystem_specific || {}).severity, (a.database_specific || {}).severity);
  for (const l of labels) if (typeof l === "string" && LABEL_SCORE[l.toUpperCase()]) { const s = LABEL_SCORE[l.toUpperCase()]; return [s, labelFor(s)]; }
  if ((osv.id || "").startsWith("MAL-")) return [10, "CRITICAL"];
  return [5, "UNKNOWN"];
}
