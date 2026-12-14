import { test } from "node:test";
import assert from "node:assert/strict";
import { scan } from "../lib/scanner.js";
import { makeFetch } from "./mock_fetch.mjs";

const NOW = Date.parse("2026-12-14T00:00:00Z");
const run = (opts = {}) => scan("https://github.com/acme/pinned", { fetchImpl: makeFetch(opts), now: NOW });
const byName = (r, n) => r.packages.find((p) => p.dep.name === n);

test("finds every dependency across manifests and lockfiles", async () => {
  const r = await run();
  const names = r.packages.map((p) => p.dep.name).sort();
  assert.deepEqual(names, ["django", "click", "evil-pkg", "github.com/spf13/pflag", "golang.org/x/net", "left-pad", "lodash"].sort());
  assert.equal(byName(r, "lodash").dep.version, "4.17.4");
  assert.equal(byName(r, "lodash").dep.resolution, "lockfile");
});

test("reports vulnerabilities only from OSV, with duplicates collapsed and the fix version", async () => {
  const r = await run();
  const dj = byName(r, "django");
  assert.equal(dj.vulns.length, 1, "PYSEC and GHSA records of one issue count once");
  assert.equal(dj.vulns[0].fixed, "3.2.13");
  assert.equal(byName(r, "lodash").vulns[0].fixed, "4.17.12");
  assert.equal(byName(r, "golang.org/x/net").vulns[0].fixed, null, "no fixed event means no invented fix");
  assert.equal(byName(r, "click").vulns.length, 0);
  assert.ok(byName(r, "evil-pkg").vulns[0].malicious);
});

test("malicious packages score 100 even in dev scope, and the repo is vulnerable", async () => {
  const r = await run();
  assert.equal(byName(r, "evil-pkg").score, 100);
  assert.equal(r.repo_score.verdict, "vulnerable");
  assert.match(r.report.en.fix_plan[0].text, /evil-pkg/);
});

test("every fact claim traces to a tool call, in English and Marathi", async () => {
  const r = await run();
  for (const lang of ["en", "mr"]) {
    assert.ok(r.trace[lang].fact_claims > 3);
    assert.equal(r.trace[lang].rate, 1, JSON.stringify(r.trace[lang].failures));
  }
  assert.ok(r.report.mr.top_risks[0].text.length > 0);
  assert.notEqual(r.report.mr.summary[0].text, r.report.en.summary[0].text);
});

test("an archived repository is reported as abandoned", async () => {
  const r = await run({ archived: true });
  assert.equal(r.repo_score.verdict, "abandoned");
  assert.ok(r.report.en.summary.some((c) => /archived/.test(c.text)));
});

test("every tool call is logged with an id, and nothing writes", async () => {
  const log = [];
  const r = await scan("acme/pinned", { fetchImpl: makeFetch({ log }), now: NOW });
  const tools = new Set(r.tool_calls.map((c) => c.tool));
  for (const t of ["github_meta", "list_files", "fetch_manifest", "osv_query", "scorecard"]) assert.ok(tools.has(t), t);
  assert.ok(r.tool_calls.every((c) => /^E\d+$/.test(c.id)));
  const writes = log.filter((l) => l.startsWith("POST") && !l.includes("api.osv.dev/v1/querybatch"));
  assert.deepEqual(writes, []);
});

test("without the GitHub API it still reads root manifests and says what is missing", async () => {
  const r = await run({ githubDown: true });
  assert.ok(r.errors.some((e) => /GitHub API unavailable/.test(e)));
  assert.ok(r.packages.some((p) => p.dep.name === "django"));
  assert.equal(r.repo_meta, null);
});

test("rejects input that is not a GitHub repository", async () => {
  await assert.rejects(() => scan("https://gitlab.com/x/y", { fetchImpl: makeFetch() }), /GitHub repository/);
  await assert.rejects(() => scan("gitlab.com/x", { fetchImpl: makeFetch() }), /GitHub repository/, "an owner name has no dots");
});
