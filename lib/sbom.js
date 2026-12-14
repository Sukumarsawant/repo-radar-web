// A minimal CycloneDX 1.5 SBOM of the resolved dependencies, for download from the page.
const ECO = { PyPI: "pypi", npm: "npm", Go: "golang", "crates.io": "cargo", Maven: "maven" };

export function purl(dep) {
  let name = dep.name;
  if (dep.ecosystem === "Maven" && name.includes(":")) name = name.replace(":", "/");
  else if (dep.ecosystem === "npm" && name.startsWith("@")) name = "%40" + name.slice(1);
  return `pkg:${ECO[dep.ecosystem]}/${name}${dep.version ? "@" + dep.version : ""}`;
}

export function buildSbom(repo, packages, timestamp) {
  return {
    bomFormat: "CycloneDX", specVersion: "1.5", version: 1,
    metadata: { timestamp, tools: [{ name: "repo-radar-web" }], component: { type: "application", name: repo } },
    components: packages.map((p) => ({
      type: "library", name: p.dep.name, ...(p.dep.version ? { version: p.dep.version } : {}), purl: purl(p.dep),
      properties: [{ name: "reporadar:manifest", value: p.dep.manifest }, { name: "reporadar:scope", value: p.dep.scope },
        { name: "reporadar:risk", value: String(p.score) }],
    })),
  };
}
