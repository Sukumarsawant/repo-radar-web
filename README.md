<p align="center"><img src="docs/logo.svg" width="128" alt="Repo Radar Web logo"></p>

<h1 align="center">Repo Radar Web</h1>

<p align="center"><em>An open agentic website that scans your dependencies in the browser.</em></p>

<p align="center"><a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a></p>

Supply-chain risk for a public GitHub repository, as an **open agentic website**.

Paste a repository. The page reads its manifests and lockfiles, checks every exact version
against the [OSV](https://osv.dev) vulnerability database, scores each dependency with
named weights, and writes a short report in English or Marathi in which every fact cites
the logged tool call it came from. An assistant on the page, a two-agent Neuro SAN network
that runs in the visitor's browser on the visitor's own LLM key, can run the scan, explain
any score and show the evidence behind any line.

It follows Cognizant AI Labs' [Worldwide Agentic Web MVP spec](https://github.com/cognizant-ai-labs/agentic-web):
the site publishes `agent-manifest.json` and a resolved network file, ships the browser
runtime in `runtime/`, exposes its own functions as `website_*` tools, and shares
read-only scans with other agent sites through `bridge/`.

![Report](docs/screenshots/01_report_en.png)

## Quickstart

Needs Node.js 22 or newer and nothing else.

```shell
npm start          # serves the site on http://127.0.0.1:8080
npm test           # 29 tests, offline
```

Open the page, paste `OWASP/NodeGoat`, and press Scan. To use the assistant, open
**AI model settings** in the assistant panel and connect a provider with your own key.

## Architecture

```mermaid
flowchart LR
  V[Visitor] --> P[index.html + script.js<br/>App.page]
  P -->|scan| S[lib/scanner.js]
  S --> T[lib/tools.js<br/>logged tool calls E1..En]
  T --> GH[GitHub API<br/>repo meta, file tree]
  T --> RAW[raw.githubusercontent.com<br/>manifests, lockfiles]
  T --> OSV[api.osv.dev<br/>querybatch + records]
  T --> SC[OpenSSF Scorecard API]
  S --> SCORE[lib/scoring.js] --> REP[lib/report.js<br/>en + mr] --> TR[lib/trace.js<br/>claim check]
  A[Assistant: runtime/] -->|website_* tools| ACT[site-actions.js] --> P
  O[Other agent sites] -->|bridge/action-bridge.html| B[bridge/bridge-actions.js<br/>read-only scan]
```

| Step | Tool (logged) | Source |
| --- | --- | --- |
| Repository details | `github_meta` | `api.github.com/repos/{owner}/{repo}` and its contributors |
| File list | `list_files` | Git tree of the default branch |
| Manifests | `fetch_manifest` | `requirements.txt`, `package.json` (+ `package-lock.json`, `yarn.lock`), `go.mod`, `Cargo.toml` (+ `Cargo.lock`), `pom.xml` |
| Vulnerabilities | `osv_query` | One OSV `querybatch` for exact versions, then each matching record |
| Scorecard | `scorecard` | `api.securityscorecards.dev` for the scanned repository |

If GitHub's API is unavailable (it allows 60 unauthenticated calls an hour per visitor),
the scan reads the root manifests from `main` or `master` and says what it could not check.

### The agent network

| Agent | Tools | Job |
| --- | --- | --- |
| `repo_radar_assistant` (front) | `website_scan_repository`, `website_get_scan_summary`, `website_get_package`, `risk_explainer` | Scans, answers about the scan, replies in the visitor's language |
| `risk_explainer` | `website_get_package`, `website_get_evidence`, `website_get_scoring_weights` | Shows how a score adds up and which tool call returned which value |

| Action | Effect | Wraps |
| --- | --- | --- |
| `scan_repository` | write (replaces the scan on the page; reads only public data) | `App.page.scan` |
| `get_scan_summary` | read | `App.page.getState` |
| `get_package` | read | `App.page.getPackage` |
| `get_evidence` | read | `App.page.getEvidence` |
| `get_scoring_weights` | read | `App.page.getWeights` |

There is no irreversible action. The source of truth for the network is
`repo_radar_web.hocon`; `repo_radar_web.network.json`, `agent-mcp.json`, `.well-known/`
and the two generated files in `bridge/` are built from it.

**Network URL** once hosted: `https://<your-host>/repo_radar_web`. Other agent sites
that call it get two read-only shared actions, `scan_repository` and
`get_scoring_weights`, open to every site because they return only public data.

## Scoring weights

Each dependency scores up to 100 (`lib/scoring.js`, the same weights as the Python Repo Radar):

| Weight | Value |
| --- | --- |
| Worst known vulnerability | 45 × CVSS / 10 |
| Each extra advisory | +3, at most +15 |
| Known malicious package (`MAL-` id) | 100 |
| "Unmaintained" notice | 15 |
| Version could not be resolved | 6 |
| Not pinned and no lockfile | 4 |
| Scorecard, where published | 1.5 × (10 − score) |
| Development-only dependency | × 0.5 (not for malicious) |

The repository scores 0.6 × the worst package + 0.4 × the mean of the top five, plus 25 if
the repository is archived and 15 if it has had no commit for two years. It is
**abandoned** if archived or stale for two years, otherwise **vulnerable** if any
dependency has a known advisory, otherwise **clean**.

## How a claim is traced

Every fact claim in the report carries the evidence ids of the tool calls it was built
from and the exact values it states. `lib/trace.js` checks that each value appears in a
cited, successful call's arguments or result. The page shows the count ("6/6 claims traced")
and the evidence table lists every call. A clean verdict only means that no known OSV
advisory matched the resolved versions.

## Tests

`npm test` runs 29 tests with no network: a fake fetch answers GitHub, raw-file, OSV and
Scorecard requests from `tests/fixtures`.

- `tests/units.test.mjs`: version comparison, the five manifest parsers, CVSS 3.1,
  fixed-version choice, duplicate advisories, weights, the trace check, package URLs.
- `tests/scan.test.mjs`: the whole pipeline, malicious and archived cases, the GitHub
  fallback, the tool log, and that nothing but OSV's batch query is a POST.
- `tests/agentified.test.mjs`: the network passes the runtime's validator and keeps its
  grounding rules, each action is registered as the manifest says, the front agent calls
  a website tool through the real runtime with a scripted model, the scan action changes
  the page and refuses bad input, reads change nothing, and the bridge shares only reads.

Check the network build with the agentify-website skill:

```shell
node <agentify-website>/scripts/build_network.mjs repo_radar_web.hocon --manifest agent-manifest.json --check
```

## Hosting

Any static host works. `_headers` sets the CORS header on the public agent files and the
Content-Security-Policy for `runtime/sandbox-worker.js` on Netlify and Cloudflare Pages.
GitHub Pages also works: it sends `Access-Control-Allow-Origin: *` on every file but cannot
set the worker's policy. Use HTTPS, because the visitor's key is stored in their browser
for this origin.

## Screenshots

`docs/screenshots/` holds the home page, the English and Marathi reports, the dependency
graph, the evidence table and the assistant. They are real scans of `OWASP/NodeGoat` in
Chromium, taken on a build machine that could not reach `api.osv.dev`, `api.github.com`
or the Scorecard API: OSV's answers came from a local copy of OSV's official export
(`docs/screenshots/osv_shim.py`), and GitHub's API was refused, so the scan used its
root-manifest fallback and lists both limits on the page. `docs/screenshots/shoot.mjs`
takes them again.

## Limits

- Static site only, with a patched copy of nsdeploy's runtime.
- `scan_repository` is a write that runs without a dialog. It only replaces what the page
  shows and reads public data, but the spec asks writes to show the visitor first.
- No maintenance data for each dependency's own repository, unlike the Python Repo Radar,
  to stay inside GitHub's unauthenticated rate limit. Only the scanned repository's
  archived flag and last push are used.
- At most 40 manifests and 80 advisory records per scan.
- Unpinned dependencies without a lockfile stay unresolved and are not checked against OSV.
- No pull requests: the web version never writes to GitHub.
- The network file, including its instructions, is public. The LLM provider must allow CORS.

## Demo

See [docs/DEMO.md](docs/DEMO.md).
