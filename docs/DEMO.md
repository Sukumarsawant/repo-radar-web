# Demo script (under 2 minutes)

The Cognizant Open Agentic Web video must show you explaining the project, not an AI voice.
Record your screen with your face or voice on. Use a key with a low spending limit.

| Time | Show | Say |
| --- | --- | --- |
| 0:00–0:12 | The home page | "This is Repo Radar Web, an open agentic website that tells you how risky a GitHub repository's dependencies are." |
| 0:12–0:35 | Paste `OWASP/NodeGoat`, press Scan, then the overview | "It reads the manifests in my browser, checks every exact version against OSV, and scores each package with named weights. NodeGoat scores high: 35 dependencies, 8 with known advisories." |
| 0:35–0:50 | Top risks and the grey evidence ids, then the evidence table | "Every line cites the tool calls it came from. E3 is the OSV query, and the page checks that each version and advisory id really appears in that result." |
| 0:50–1:05 | Switch the language to Marathi | "The report also comes in Marathi." |
| 1:05–1:35 | Assistant: "Why does marked score so high, and where did that come from?" | "The assistant is a two-agent Neuro SAN network running in the browser on my own key. It calls the page's own functions as tools, so it can only state what the scan returned." |
| 1:35–1:50 | Assistant: "Open a pull request that upgrades marked." | "It says plainly that this site cannot change repositories, and points to the fix plan instead." |
| 1:50–2:00 | `agent-manifest.json` in the browser | "Other agent websites can call this network through its bridge and get a read-only scan." |
