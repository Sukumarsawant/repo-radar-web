# Devpost text: Cognizant Open Agentic Web

**Name:** Repo Radar Web

**Tagline:** Paste a GitHub repository and an agent network in your browser tells you which dependencies put it at risk, with evidence for every line.

## What it does
Repo Radar Web scans a public GitHub repository's dependencies (Python, npm, Go, Rust and Maven), checks every exact version against the OSV vulnerability database, and scores each package with documented weights. The report names the top five risks and a three-step fix plan, in English or Marathi. Every fact in it cites the logged tool call it came from, and the page checks that each version and advisory id really appears in that call's result.

## How it uses the open agentic web
The site publishes `agent-manifest.json` and a resolved Neuro SAN network, `repo_radar_web.network.json`, and runs it in the visitor's browser with the bundled runtime and the visitor's own key. Two agents work together: a front assistant that scans and answers, and a risk explainer that adds up score components and reads evidence records. The page's own functions are exposed as five `website_*` tools with JSON schemas and effects. Other agent websites can call the network through the action bridge and get a read-only scan.

## How we built it
Plain JavaScript modules, no build step: manifest parsers, a rate-limited and cached fetch layer with an evidence log, CVSS 3.1 scoring, a report builder with Marathi templates, a claim tracer and a CycloneDX SBOM export. 29 offline tests cover the parsers, scoring, the full pipeline and the agent network running in the real runtime with a scripted model.

## Challenges
Keeping the agent honest. The assistant may only state values that a tool returned, and the report's own claims are checked against the tool log before they are shown.

## What's next
Per-dependency maintenance signals within GitHub's rate limit, a confirmation step before a scan replaces the page, and shared reads with partner security sites.
