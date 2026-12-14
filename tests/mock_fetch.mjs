// A fake fetch that answers GitHub, raw file, OSV and Scorecard requests from local fixtures,
// so the whole pipeline runs offline and deterministically.
import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = fileURLToPath(new URL(".", import.meta.url));
const REPO = join(HERE, "fixtures/repo");
const OSV = join(HERE, "fixtures/osv");

function walk(dir) {
  return readdirSync(dir).flatMap((n) => (statSync(join(dir, n)).isDirectory() ? walk(join(dir, n)) : [relative(REPO, join(dir, n)).split(sep).join("/")]));
}
const json = (body, status = 200) => ({ ok: status < 400, status, headers: { get: () => null }, json: async () => body, text: async () => JSON.stringify(body) });
const text = (body) => ({ ok: true, status: 200, headers: { get: () => null }, json: async () => JSON.parse(body), text: async () => body });

// What api.osv.dev would return for each exact (ecosystem, name, version).
const HITS = {
  "PyPI|django|3.2.0": ["PYSEC-test-django", "GHSA-dup-django"],
  "npm|lodash|4.17.4": ["GHSA-test-lodash"],
  "npm|evil-pkg|1.0.0": ["MAL-2026-0001"],
  "Go|golang.org/x/net|0.10.0": ["GO-test-net"],
};

export function makeFetch({ archived = false, pushedAt = "2026-11-30T00:00:00Z", githubDown = false, log = [] } = {}) {
  return async (url, init = {}) => {
    log.push(`${init.method || "GET"} ${url}`);
    const u = new URL(url);
    if (u.host === "api.github.com") {
      if (githubDown) return json({ message: "rate limited" }, 403);
      if (u.pathname === "/repos/acme/pinned") return json({ full_name: "acme/pinned", default_branch: "main", archived, pushed_at: pushedAt, open_issues_count: 4, stargazers_count: 12 });
      if (u.pathname === "/repos/acme/pinned/contributors") return json([{}, {}, {}, {}]);
      if (u.pathname === "/repos/acme/pinned/git/trees/main") return json({ truncated: false, tree: walk(REPO).map((p) => ({ path: p, type: "blob" })) });
      return json({ message: "Not Found" }, 404);
    }
    if (u.host === "raw.githubusercontent.com") {
      const m = u.pathname.match(/^\/acme\/pinned\/(main|master)\/(.+)$/);
      if (!m || m[1] !== "main") return json({}, 404);
      try { return text(readFileSync(join(REPO, decodeURIComponent(m[2])), "utf8")); } catch { return json({}, 404); }
    }
    if (u.host === "api.osv.dev") {
      if (u.pathname === "/v1/querybatch") {
        const body = JSON.parse(init.body);
        return json({ results: body.queries.map((q) => ({ vulns: (HITS[`${q.package.ecosystem}|${q.package.ecosystem === "PyPI" ? q.package.name.toLowerCase() : q.package.name}|${q.version}`] || []).map((id) => ({ id })) })) });
      }
      const id = decodeURIComponent(u.pathname.replace("/v1/vulns/", ""));
      try { return json(JSON.parse(readFileSync(join(OSV, `${id}.json`), "utf8"))); } catch { return json({}, 404); }
    }
    if (u.host === "api.securityscorecards.dev") return json({ score: 6.2, date: "2026-12-01" });
    return json({}, 404);
  };
}
