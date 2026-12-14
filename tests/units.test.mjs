import { test } from "node:test";
import assert from "node:assert/strict";
import { compareVersions, maxVersion, isExactPin, pickLocked } from "../lib/versions.js";
import { parseRequirements, parsePackageJson, parseGoMod, parseCargoToml, parsePom } from "../lib/manifests.js";
import { cvss3BaseScore, severityOf } from "../lib/severity.js";
import { scorePackage, scoreRepo, WEIGHTS } from "../lib/scoring.js";
import { checkClaim } from "../lib/trace.js";
import { fixedAbove, dedupe } from "../lib/tools.js";
import { purl } from "../lib/sbom.js";

test("version comparison", () => {
  assert.ok(compareVersions("1.10.0", "1.9.9") > 0);
  assert.ok(compareVersions("2.0.0-rc.1", "2.0.0") < 0);
  assert.ok(compareVersions("v0.10.0", "0.9.0") > 0);
  assert.equal(maxVersion(["3.2.13", "3.2.9", null]), "3.2.13");
  assert.ok(isExactPin("PyPI", "==3.2.0") && !isExactPin("PyPI", ">=3.2"));
  assert.ok(isExactPin("npm", "1.3.0") && !isExactPin("npm", "^1.3.0"));
  assert.equal(pickLocked("^4.17.0", ["4.17.4"]), "4.17.4");
});

test("manifest parsers", () => {
  const req = parseRequirements("requirements.txt", "Django==3.2.0\nrequests>=2.0  # loose\n-r other.txt\n");
  assert.deepEqual(req.map((d) => [d.name, d.version, d.pinned]), [["django", "3.2.0", true], ["requests", null, false]]);
  const npm = parsePackageJson("package.json", '{"dependencies":{"a":"1.0.0","b":"^2.0.0"},"devDependencies":{"c":"3.0.0"}}');
  assert.deepEqual(npm.map((d) => [d.name, d.version, d.scope]), [["a", "1.0.0", "runtime"], ["b", null, "runtime"], ["c", "3.0.0", "dev"]]);
  const go = parseGoMod("go.mod", "module x\nrequire golang.org/x/net v0.10.0\n");
  assert.equal(go[0].version, "0.10.0");
  const cargo = parseCargoToml("Cargo.toml", '[dependencies]\nserde = "=1.0.100"\n');
  assert.equal(cargo[0].version, "1.0.100");
  const pom = parsePom("pom.xml", "<project><properties><v>2.14.1</v></properties><dependencies><dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>${v}</version></dependency></dependencies></project>");
  assert.deepEqual([pom[0].name, pom[0].version], ["org.apache.logging.log4j:log4j-core", "2.14.1"]);
});

test("CVSS 3.1 base score and severity fallbacks", () => {
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8);
  assert.equal(cvss3BaseScore("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"), 9.1);
  assert.deepEqual(severityOf({ id: "X", database_specific: { severity: "HIGH" } }), [8, "HIGH"]);
  assert.deepEqual(severityOf({ id: "MAL-1" }), [10, "CRITICAL"]);
  assert.deepEqual(severityOf({ id: "Y" }), [5, "UNKNOWN"]);
});

test("fix version is the smallest fixed event above the current version", () => {
  const osv = { affected: [{ package: { ecosystem: "PyPI", name: "Django" }, ranges: [{ events: [{ introduced: "3.2" }, { fixed: "3.2.13" }, { introduced: "4.0" }, { fixed: "4.0.4" }] }] }] };
  assert.equal(fixedAbove(osv, "PyPI", "django", "3.2.0"), "3.2.13");
  assert.equal(fixedAbove(osv, "PyPI", "django", "4.0.1"), "4.0.4");
  assert.equal(fixedAbove(osv, "npm", "django", "3.2.0"), null);
  const d = dedupe([{ id: "A", aliases: ["CVE-1"], severity: 7 }, { id: "B", aliases: ["CVE-1"], severity: 9 }]);
  assert.deepEqual(d.map((v) => v.id), ["B"]);
});

test("scoring uses the documented weights", () => {
  const dep = { version: "1.0.0", pinned: true, scope: "runtime" };
  const s = scorePackage(dep, [{ severity: 10 }, { severity: 5 }]);
  assert.equal(s.score, WEIGHTS.vuln_max_severity + WEIGHTS.vuln_extra_count);
  assert.equal(scorePackage({ ...dep, scope: "dev" }, [{ severity: 10 }]).score, WEIGHTS.vuln_max_severity * WEIGHTS.dev_multiplier);
  assert.equal(scorePackage({ version: null, pinned: false, scope: "runtime" }, []).score, WEIGHTS.unresolved);
  const repo = scoreRepo([{ score: 50, vulns: [] }, { score: 10, vulns: [] }], { archived: false, days_since_commit: 800 });
  assert.equal(repo.verdict, "abandoned");
  assert.equal(repo.score, Math.round((0.6 * 50 + 0.4 * 30 + 15) * 10) / 10);
});

test("trace check rejects a claim whose value no cited tool returned", () => {
  const calls = { E1: { status: "ok", args: {}, result: { id: "GHSA-1", fixed: "1.2.3" } } };
  assert.equal(checkClaim({ kind: "fact", evidence: ["E1"], facts: { vuln_id: "GHSA-1" } }, calls).traceable, true);
  assert.equal(checkClaim({ kind: "fact", evidence: ["E1"], facts: { fixed: "9.9.9" } }, calls).traceable, false);
  assert.equal(checkClaim({ kind: "fact", evidence: [], facts: {} }, calls).traceable, false);
});

test("package URLs", () => {
  assert.equal(purl({ ecosystem: "npm", name: "@scope/x", version: "1.0.0" }), "pkg:npm/%40scope/x@1.0.0");
  assert.equal(purl({ ecosystem: "Maven", name: "g:a", version: "1" }), "pkg:maven/g/a@1");
});
