// Checks that every fact claim cites a successful tool call whose arguments or result
// contain each value the claim states. A port of reporadar/trace.py.
function flatten(v) {
  if (v && typeof v === "object") {
    if (Array.isArray(v)) return v.flatMap(flatten);
    return Object.entries(v).flatMap(([k, x]) => [k, ...flatten(x)]);
  }
  return [v];
}
function found(v, hay) {
  if (typeof v === "boolean") return hay.some((h) => h === v);
  if (typeof v === "number") return hay.some((h) => typeof h === "number" && Math.abs(h - v) < 1e-9);
  return hay.some((h) => typeof h !== "boolean" && String(h) === String(v));
}

export function checkClaim(claim, calls) {
  if (claim.kind !== "fact") return { traceable: null, missing: [] };
  const cited = (claim.evidence || []).map((e) => calls[e]).filter((c) => c && c.status === "ok");
  if (!cited.length) return { traceable: false, missing: ["<no successful cited tool call>"] };
  const hay = cited.flatMap((c) => [...flatten(c.result), ...flatten(c.args)]);
  const missing = [];
  for (const [key, val] of Object.entries(claim.facts || {})) {
    if (key === "count") continue; // derived from the cited records
    for (const v of val && typeof val === "object" ? flatten(val) : [val]) if (!found(v, hay)) missing.push(`${key}=${v}`);
  }
  return { traceable: missing.length === 0, missing };
}

export function checkReport(report, calls) {
  let total = 0, ok = 0;
  const failures = [];
  for (const section of ["summary", "top_risks", "fix_plan"]) {
    for (const claim of report[section] || []) {
      const res = checkClaim(claim, calls);
      claim.trace = res;
      if (res.traceable === null) continue;
      total += 1;
      if (res.traceable) ok += 1; else failures.push({ text: claim.text, missing: res.missing });
    }
  }
  return { fact_claims: total, traceable: ok, rate: total ? ok / total : 1, failures };
}
