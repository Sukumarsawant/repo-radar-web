// Explicit, logged, read-only tools for the in-browser scan.
// Every call gets an evidence id (E1, E2, ...) and is kept with its arguments and result,
// so each claim in the report can be traced back. Requests are rate limited per host,
// cached for the session, and honour Retry-After. No token is ever logged.
import { compareVersions } from "./versions.js";
import { severityOf } from "./severity.js";
import { normPypi } from "./manifests.js";

export const LIMITS = { per_host_ms: 250, max_files: 40, max_vuln_details: 80, osv_batch: 500, retries: 2 };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class HttpError extends Error {
  constructor(status, url) { super(`HTTP ${status} for ${url}`); this.status = status; }
}

/** HTTP with a per-host gap between requests, a session cache, and Retry-After support. */
export class Http {
  constructor(fetchImpl = globalThis.fetch.bind(globalThis), opts = {}) {
    this.fetch = fetchImpl; this.cache = new Map(); this.last = new Map();
    this.gap = opts.gapMs ?? LIMITS.per_host_ms; this.headers = opts.headers || {};
  }
  async _wait(host) {
    const wait = (this.last.get(host) || 0) + this.gap - Date.now();
    if (wait > 0) await sleep(wait);
    this.last.set(host, Date.now());
  }
  async request(url, { method = "GET", body, as = "json" } = {}) {
    const key = method + " " + url + (body ? " " + JSON.stringify(body) : "");
    if (this.cache.has(key)) return this.cache.get(key);
    const host = new URL(url).host;
    for (let attempt = 0; ; attempt++) {
      await this._wait(host);
      const init = { method, headers: { Accept: "application/json", ...this.headers } };
      if (body) { init.body = JSON.stringify(body); init.headers["Content-Type"] = "application/json"; }
      const res = await this.fetch(url, init);
      if ((res.status === 429 || res.status === 503) && attempt < LIMITS.retries) {
        const ra = Number(res.headers?.get?.("Retry-After"));
        await sleep(Math.min(30, Number.isFinite(ra) && ra > 0 ? ra : 2 ** attempt) * 1000);
        continue;
      }
      if (!res.ok) throw new HttpError(res.status, url);
      const out = as === "text" ? await res.text() : await res.json();
      this.cache.set(key, out);
      return out;
    }
  }
}

/** The tool-call log. call() runs a tool and records it whether it succeeds or fails. */
export class ToolLog {
  constructor() { this.calls = {}; this.n = 0; }
  async call(tool, args, fn) {
    const id = `E${++this.n}`, started = Date.now();
    const rec = { id, tool, args, status: "ok", started_at: new Date(started).toISOString() };
    this.calls[id] = rec;
    try {
      const result = await fn();
      rec.result = result;
      return [id, result];
    } catch (e) {
      rec.status = "error"; rec.error = String(e.message || e);
      throw Object.assign(e, { evidence: id });
    } finally {
      rec.duration_ms = Date.now() - started;
    }
  }
  list() { return Object.values(this.calls); }
}

export function parseRepoUrl(input) {
  const s = String(input || "").trim().replace(/\.git$/, "").replace(/\/+$/, "");
  const m = s.match(/^(?:https?:\/\/)?(?:www\.)?github\.com\/([A-Za-z0-9-]+)\/([\w.-]+)(?:\/.*)?$/i) || s.match(/^([A-Za-z0-9-]+)\/([\w.-]+)$/);
  if (!m) throw new Error("Enter a public GitHub repository, like owner/name or https://github.com/owner/name");
  return { owner: m[1], repo: m[2] };
}

const daysSince = (iso, now) => (iso ? Math.floor((now - Date.parse(iso)) / 86400000) : null);

/** github_meta: archived flag, last push, open issues, stars and contributor count. */
export async function githubMeta(http, owner, repo, now = Date.now()) {
  const r = await http.request(`https://api.github.com/repos/${owner}/${repo}`);
  let contributors = null;
  try {
    const c = await http.request(`https://api.github.com/repos/${owner}/${repo}/contributors?per_page=100&anon=1`);
    contributors = Array.isArray(c) ? c.length : null;
  } catch { contributors = null; }
  return {
    full_name: r.full_name, default_branch: r.default_branch, archived: !!r.archived, pushed_at: r.pushed_at,
    days_since_commit: daysSince(r.pushed_at, now), open_issues: r.open_issues_count, stars: r.stargazers_count, contributors,
  };
}

/** fetch_manifest: list manifest and lockfile paths in the tree, then read each file. */
export async function listTree(http, owner, repo, branch) {
  const t = await http.request(`https://api.github.com/repos/${owner}/${repo}/git/trees/${encodeURIComponent(branch)}?recursive=1`);
  return { truncated: !!t.truncated, paths: (t.tree || []).filter((n) => n.type === "blob").map((n) => n.path) };
}
export async function readFile(http, owner, repo, branch, path) {
  const enc = path.split("/").map(encodeURIComponent).join("/");
  return http.request(`https://raw.githubusercontent.com/${owner}/${repo}/${encodeURIComponent(branch)}/${enc}`, { as: "text" });
}

const sameName = (eco, a, b) => (eco === "PyPI" ? normPypi(a) === normPypi(b) : a === b);

/** Smallest "fixed" event above the current version in the advisory's ranges for this package. */
export function fixedAbove(osv, ecosystem, name, version) {
  const fixes = [];
  for (const aff of osv.affected || []) {
    const p = aff.package || {};
    if ((p.ecosystem || "").split(":")[0] !== ecosystem || !sameName(ecosystem, p.name || "", name)) continue;
    for (const r of aff.ranges || []) for (const ev of r.events || []) if (ev.fixed) fixes.push(ev.fixed);
  }
  const above = fixes.filter((f) => compareVersions(f, version) > 0).sort(compareVersions);
  return above[0] || null;
}

/** Turn one OSV record into the vulnerability shape the scorer and report use. */
export function toVuln(osv, q) {
  const [severity, label] = severityOf(osv);
  let informational = null;
  for (const aff of osv.affected || []) informational = informational || (aff.database_specific || {}).informational || null;
  return {
    id: osv.id, aliases: [...new Set(osv.aliases || [])].sort(),
    summary: (osv.summary || (osv.details || "").slice(0, 160)).trim(),
    severity, severity_label: label, fixed: fixedAbove(osv, q.ecosystem, q.name, q.version),
    malicious: osv.id.startsWith("MAL-"), informational,
  };
}

/** Collapse GHSA/PYSEC/CVE duplicates of one issue, keeping the most severe record. */
export function dedupe(found) {
  const out = [];
  for (const v of [...found].sort((a, b) => b.severity - a.severity || (a.id < b.id ? -1 : 1))) {
    const ids = new Set([v.id, ...v.aliases]);
    if (out.some((o) => [o.id, ...o.aliases].some((x) => ids.has(x)))) continue;
    out.push(v);
  }
  return out;
}

/** osv_query: one querybatch for exact versions, then the full record of each hit. */
export async function osvQuery(http, queries) {
  const ids = [];
  for (let i = 0; i < queries.length; i += LIMITS.osv_batch) {
    const chunk = queries.slice(i, i + LIMITS.osv_batch);
    const res = await http.request("https://api.osv.dev/v1/querybatch", {
      method: "POST", body: { queries: chunk.map((q) => ({ package: { ecosystem: q.ecosystem, name: q.name }, version: q.version })) },
    });
    (res.results || []).forEach((r, j) => ids.push((r.vulns || []).map((v) => v.id)));
  }
  let fetched = 0, skipped = 0;
  const results = [];
  for (let i = 0; i < queries.length; i++) {
    const found = [];
    for (const id of ids[i] || []) {
      if (fetched >= LIMITS.max_vuln_details) { skipped++; continue; }
      fetched++;
      found.push(toVuln(await http.request(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`), queries[i]));
    }
    results.push(dedupe(found));
  }
  return { backend: "api.osv.dev", results, details_fetched: fetched, details_skipped: skipped };
}

/** scorecard: OpenSSF Scorecard result for a GitHub repo, or null when none is published. */
export async function scorecard(http, owner, repo) {
  try {
    const r = await http.request(`https://api.securityscorecards.dev/projects/github.com/${owner}/${repo}`);
    return { score: typeof r.score === "number" ? r.score : null, date: r.date || null };
  } catch (e) {
    if (e instanceof HttpError && e.status === 404) return { score: null, date: null };
    throw e;
  }
}
