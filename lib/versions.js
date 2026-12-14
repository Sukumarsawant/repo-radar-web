// Version helpers: exact-pin checks, comparison, and the "highest fix" choice.
// Comparison is numeric on dot-separated parts with pre-releases sorting first,
// which matches SemVer, Go, Cargo and the common PEP 440 and Maven cases.

/**
 * Split a version into comparable parts.
 * :param v: A version string such as "1.2.3", "v1.2.3-rc.1" or "2.0.0.post1".
 * :return: {nums, pre} or null when there is no leading number.
 */
export function parseVersion(v) {
  if (typeof v !== "string") return null;
  const m = v.trim().replace(/^[v=]+/, "").match(/^(\d+(?:\.\d+)*)(.*)$/);
  if (!m) return null;
  return { nums: m[1].split(".").map(Number), pre: m[2].replace(/^[-.+]/, "") };
}

/** Compare two versions: negative, zero or positive. Unparseable versions sort first. */
export function compareVersions(a, b) {
  const pa = parseVersion(a), pb = parseVersion(b);
  if (!pa || !pb) return (pa ? 1 : 0) - (pb ? 1 : 0);
  const n = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < n; i++) {
    const d = (pa.nums[i] || 0) - (pb.nums[i] || 0);
    if (d) return d;
  }
  const preRank = (p) => (!p ? 1 : /^(post|p\d|\+)/i.test(p) ? 2 : 0); // release > pre-release, post > release
  const r = preRank(pa.pre) - preRank(pb.pre);
  if (r) return r;
  return pa.pre < pb.pre ? -1 : pa.pre > pb.pre ? 1 : 0;
}

/** The highest version in a list, or null. */
export function maxVersion(list) {
  let best = null;
  for (const v of list) if (v && (best === null || compareVersions(v, best) > 0)) best = v;
  return best;
}

/** True when a manifest spec names exactly one version. */
export function isExactPin(ecosystem, spec) {
  const s = (spec || "").trim();
  if (ecosystem === "PyPI") return /^===?\s*[\w.!+-]+$/.test(s) && !s.includes("*");
  if (ecosystem === "npm") return /^=?v?\d+\.\d+\.\d+([-+][\w.-]+)?$/.test(s);
  if (ecosystem === "crates.io") return /^=\s*\d+\.\d+\.\d+([-+][\w.-]+)?$/.test(s);
  return /^\d[\w.-]*$/.test(s);
}

/**
 * Pick the locked version that a caret-style requirement (npm ^/~ ranges, Cargo default)
 * would install, from the versions a lockfile lists.
 * :return: The highest compatible candidate, or null.
 */
export function pickLocked(spec, candidates) {
  const uniq = [...new Set(candidates.filter(Boolean))];
  if (uniq.length === 1) return uniq[0];
  const base = parseVersion((spec || "").replace(/^[\^~>=<\s]+/, ""));
  if (!base) return null;
  const ok = uniq.filter((c) => {
    const p = parseVersion(c);
    if (!p || compareVersions(c, base.nums.join(".")) < 0) return false;
    if (base.nums[0] > 0) return p.nums[0] === base.nums[0];
    return p.nums[0] === 0 && p.nums[1] === base.nums[1];
  });
  return maxVersion(ok);
}
