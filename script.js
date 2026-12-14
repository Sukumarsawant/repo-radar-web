// Repo Radar Web: the page. App.page holds the state and the operations; the page's own
// form and the assistant's site actions call the same methods.
import { scan as runScan } from "./lib/scanner.js";
import { parseRepoUrl } from "./lib/tools.js";
import { WEIGHTS, REPO_WEIGHTS } from "./lib/scoring.js";
import { summarize } from "./lib/summary.js";

const LANGS = ["en", "mr"];
const MAX_EVIDENCE_CHARS = 4000;
const STEP_TEXT = {
  github_meta: "Reading repository details from GitHub",
  fetch_manifest: "Reading manifests and lockfiles",
  osv_query: "Checking each version against OSV",
  scorecard: "Reading the OpenSSF Scorecard",
  score: "Scoring and writing the report",
};
const $ = (id) => document.getElementById(id);
const el = (tag, text, cls) => {
  const e = document.createElement(tag);
  if (text != null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
};
const band = (s) => (s >= 70 ? "critical" : s >= 40 ? "high" : s >= 15 ? "medium" : s > 0 ? "low" : "none");

class Page {
  constructor() {
    this.status = "idle"; this.step = null; this.lang = "en"; this.result = null; this.error = null;
    this.version = 0; this.fetchImpl = undefined; this.now = undefined;
  }

  /** Tests and the bridge can swap the network layer; the page uses the browser's fetch. */
  useFetch(fetchImpl, now) { this.fetchImpl = fetchImpl; this.now = now; }

  /** Scan a public GitHub repository. Refuses bad input or a second scan, changing nothing. */
  async scan(repository, language) {
    if (this.status === "scanning") return { ok: false, reason: "A scan is already running. Wait for it to finish." };
    let parsed;
    try { parsed = parseRepoUrl(repository); } catch (e) { return { ok: false, reason: e.message, field: "repository" }; }
    if (language != null && !LANGS.includes(language)) return { ok: false, reason: "Language must be en or mr.", field: "language" };
    if (language) this.lang = language;
    this.status = "scanning"; this.step = null; this.error = null; this.version += 1;
    View.render(this);
    try {
      const opts = { fetchImpl: this.fetchImpl, onStep: (s) => { this.step = s; View.renderStatus(this); } };
      if (this.now) opts.now = this.now;
      this.result = await runScan(`${parsed.owner}/${parsed.repo}`, opts);
      this.status = "done";
    } catch (e) {
      this.status = "error"; this.error = String(e.message || e); this.result = null;
    }
    this.step = null; this.version += 1;
    View.render(this);
    return this.getState();
  }

  /** Show the report in English or Marathi. */
  setLanguage(language) {
    if (!LANGS.includes(language)) return { ok: false, reason: "Language must be en or mr.", field: "language" };
    this.lang = language; this.version += 1;
    View.render(this);
    return { ok: true, language };
  }

  /** A compact, plain-JSON copy of what the page shows. */
  getState() {
    const base = { status: this.status, step: this.step, language: this.lang, version: this.version };
    if (this.status === "error") return { ...base, error: this.error };
    const r = this.result;
    if (!r) return base;
    return { ...base, ...summarize(r, this.lang) };
  }

  /** One dependency in full: its vulnerabilities, notices, score parts and evidence ids. */
  getPackage(name, ecosystem) {
    if (!this.result) return { ok: false, reason: "No scan yet. Scan a repository first." };
    const want = String(name || "").trim().toLowerCase();
    const hits = this.result.packages.filter((p) => p.dep.name.toLowerCase() === want && (!ecosystem || p.dep.ecosystem === ecosystem));
    if (!hits.length) return { ok: false, reason: `No dependency named ${name} in the last scan.`, field: "name" };
    return {
      ok: true,
      packages: hits.map((p) => ({
        name: p.dep.name, ecosystem: p.dep.ecosystem, version: p.dep.version, spec: p.dep.spec, manifest: p.dep.manifest,
        scope: p.dep.scope, resolution: p.dep.resolution, pinned: p.dep.pinned, score: p.score, score_components: p.components,
        unknown: p.unknown, evidence: p.dep.evidence,
        vulnerabilities: p.vulns.map((v) => ({ id: v.id, aliases: v.aliases, summary: v.summary, severity: v.severity, label: v.severity_label, fixed: v.fixed, malicious: v.malicious, evidence: v.evidence })),
        notices: p.notices.map((v) => ({ id: v.id, kind: v.informational, summary: v.summary, evidence: v.evidence })),
      })),
    };
  }

  /** One logged tool call by its evidence id, with a long result shortened. */
  getEvidence(id) {
    if (!this.result) return { ok: false, reason: "No scan yet. Scan a repository first." };
    const c = this.result.tool_calls.find((x) => x.id === id);
    if (!c) return { ok: false, reason: `No tool call ${id} in the last scan.`, field: "id" };
    const text = JSON.stringify(c.result ?? null);
    return {
      ok: true, id: c.id, tool: c.tool, args: c.args, status: c.status, error: c.error, duration_ms: c.duration_ms,
      result: text.length <= MAX_EVIDENCE_CHARS ? c.result : { shortened: true, first_characters: text.slice(0, MAX_EVIDENCE_CHARS) },
    };
  }

  /** The named weights the scores use. */
  getWeights() { return { package: { ...WEIGHTS }, repo: { ...REPO_WEIGHTS } }; }
}

/** Draws the page from the state. Uses only ids from index.html and createElement. */
class View {
  static render(page) {
    View.renderStatus(page);
    const r = page.result, done = page.status === "done" && r;
    $("results").hidden = !done;
    $("lang").value = page.lang;
    if (!done) return;
    const rep = r.report[page.lang];
    $("repo-name").textContent = r.repo;
    $("repo-score").textContent = String(r.repo_score.score);
    $("repo-score").className = `score ${band(r.repo_score.score)}`;
    $("repo-verdict").textContent = r.report[page.lang].summary[0].text;
    $("dep-count").textContent = String(r.packages.length);
    $("vuln-count").textContent = String(r.packages.filter((p) => p.vulns.length).length);
    $("trace-rate").textContent = `${r.trace[page.lang].traceable}/${r.trace[page.lang].fact_claims}`;
    View.claims($("summary"), rep.summary.slice(1));
    View.claims($("risks"), rep.top_risks, true);
    View.claims($("plan"), rep.fix_plan, true);
    View.packages(r);
    View.graph(r);
    View.evidence(r);
    const errs = $("errors");
    errs.replaceChildren(...r.errors.map((e) => el("li", e)));
    $("errors-box").hidden = r.errors.length === 0;
    $("download-sbom").disabled = false; $("download-json").disabled = false;
  }

  static renderStatus(page) {
    const s = $("scan-status");
    if (page.status === "scanning") s.textContent = page.step ? `${STEP_TEXT[page.step] || page.step}…` : "Starting the scan…";
    else if (page.status === "error") s.textContent = `The scan stopped: ${page.error}`;
    else if (page.status === "done") s.textContent = `Scanned ${page.result.repo} in ${page.result.tool_calls.length} logged tool calls.`;
    else s.textContent = "Enter a public GitHub repository to scan.";
    $("scan-button").disabled = page.status === "scanning";
  }

  static claims(list, claims, numbered = false) {
    list.replaceChildren(...claims.map((c) => {
      const li = el("li", c.text);
      for (const ev of c.evidence || []) li.append(" ", el("span", ev, "ev"));
      if (c.trace && c.trace.traceable === false) li.append(" ", el("span", "not traced", "warn"));
      return li;
    }));
    if (numbered) list.setAttribute("data-count", String(claims.length));
  }

  static packages(r) {
    const body = $("package-rows");
    const ranked = [...r.packages].sort((a, b) => b.score - a.score || (a.dep.name < b.dep.name ? -1 : 1));
    body.replaceChildren(...ranked.map((p) => {
      const tr = document.createElement("tr");
      const ids = p.vulns.map((v) => v.id).concat(p.notices.map((v) => `${v.id} (notice)`));
      for (const [v, cls] of [[p.dep.name], [p.dep.ecosystem], [p.dep.version ?? "unresolved"], [p.dep.scope],
        [p.score, `score ${band(p.score)}`], [ids.length ? ids.join(", ") : "none"], [p.dep.manifest]]) tr.append(el("td", v, cls));
      return tr;
    }));
  }

  /** Repository, then manifests, then packages, coloured by risk. Needs a real browser. */
  static graph(r) {
    const box = $("graph");
    if (typeof document.createElementNS !== "function") return;
    const NS = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(NS, "svg");
    const manifests = [...new Set(r.packages.map((p) => p.dep.manifest))];
    const rows = Math.max(r.packages.length, manifests.length, 1), h = Math.max(160, rows * 22 + 20);
    svg.setAttribute("viewBox", `0 0 900 ${h}`); svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", `Dependency graph of ${r.repo}: ${manifests.length} manifests, ${r.packages.length} packages`);
    const node = (x, y, text, cls) => {
      const g = document.createElementNS(NS, "g"); g.setAttribute("class", `node ${cls}`);
      const c = document.createElementNS(NS, "circle"); c.setAttribute("cx", x); c.setAttribute("cy", y); c.setAttribute("r", 6);
      const t = document.createElementNS(NS, "text"); t.setAttribute("x", x + 10); t.setAttribute("y", y + 4); t.textContent = text;
      g.append(c, t); return g;
    };
    const line = (x1, y1, x2, y2) => {
      const l = document.createElementNS(NS, "line");
      for (const [k, v] of Object.entries({ x1, y1, x2, y2 })) l.setAttribute(k, v);
      return l;
    };
    const rootY = h / 2, my = (i) => 10 + (i + 0.5) * ((h - 20) / manifests.length), py = (i) => 20 + i * 22;
    const ranked = [...r.packages].sort((a, b) => a.dep.manifest.localeCompare(b.dep.manifest) || b.score - a.score);
    ranked.forEach((p, i) => svg.append(line(330, my(manifests.indexOf(p.dep.manifest)), 560, py(i))));
    manifests.forEach((m, i) => svg.append(line(40, rootY, 330, my(i))));
    svg.append(node(40, rootY, r.repo, "repo"));
    manifests.forEach((m, i) => svg.append(node(330, my(i), m, "manifest")));
    ranked.forEach((p, i) => svg.append(node(560, py(i), `${p.dep.name} ${p.dep.version ?? "?"} · ${p.score}`, band(p.score))));
    box.replaceChildren(svg);
  }

  static evidence(r) {
    $("evidence-rows").replaceChildren(...r.tool_calls.map((c) => {
      const tr = document.createElement("tr");
      const args = JSON.stringify(c.args); 
      for (const v of [c.id, c.tool, args.length > 120 ? args.slice(0, 117) + "…" : args, c.status, `${c.duration_ms} ms`]) tr.append(el("td", v));
      return tr;
    }));
  }

  static download(name, data) {
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = name; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  /** Wire the page's own controls to the same operations the assistant uses. */
  static wire(page) {
    $("scan-form").addEventListener("submit", (ev) => {
      ev.preventDefault?.();
      page.scan($("repo-input").value, $("lang").value).then((res) => {
        if (res && res.ok === false) { $("scan-status").textContent = res.reason; $("repo-input").focus?.(); }
      });
    });
    $("lang").addEventListener("change", () => page.setLanguage($("lang").value));
    $("download-sbom").addEventListener("click", () => page.result && View.download(`${page.result.repo.replace("/", "_")}.cdx.json`, page.result.sbom));
    $("download-json").addEventListener("click", () => page.result && View.download(`${page.result.repo.replace("/", "_")}.scan.json`, page.result));
    for (const b of ["example-1", "example-2", "example-3"]) {
      $(b).addEventListener("click", () => { $("repo-input").value = $(b).dataset.repo || $(b).getAttribute("data-repo"); });
    }
    View.render(page);
  }
}

export class App {
  static page = new Page();
}
View.wire(App.page);
