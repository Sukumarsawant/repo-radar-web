// Manifest and lockfile parsers. A JavaScript port of Repo Radar's reporadar/manifests/parsers.py.
// Only direct dependencies are listed; lockfiles give the version that is actually installed.
import { isExactPin, pickLocked } from "./versions.js";

export const LOCKFILES = ["package-lock.json", "yarn.lock", "Cargo.lock"];
const base = (p) => p.split("/").pop();
const dir = (p) => p.split("/").slice(0, -1).join("/");

/** True for the manifest files Repo Radar reads. */
export function isManifest(path) {
  const name = base(path), parent = dir(path).split("/").pop();
  if (["package.json", "go.mod", "Cargo.toml", "pom.xml"].includes(name)) return !path.includes("node_modules/");
  return /^requirements[\w.-]*\.txt$/.test(name) || (parent === "requirements" && name.endsWith(".txt"));
}

export const isLockfile = (path) => LOCKFILES.includes(base(path));
export const normPypi = (n) => n.replace(/[-_.]+/g, "-").toLowerCase();

function dep(ecosystem, name, spec, version, manifest, scope, pinned, resolution) {
  return { ecosystem, name, spec, version, manifest, scope, pinned, resolution };
}

export function parseRequirements(path, text) {
  const scope = /(dev|test|lint|doc|ci)/i.test(base(path)) ? "dev" : "runtime";
  const out = [];
  for (const raw of text.replace(/\\\n/g, " ").split(/\r?\n/)) {
    let line = raw.split(" #")[0].trim();
    if (!line || /^(#|-|git\+|https?:|file:|\.)/.test(line)) continue;
    line = line.split(";")[0].trim().split(/\s+--hash/)[0].trim();
    if (line.includes("@") && line.includes("://")) continue;
    const m = line.match(/^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$/);
    if (!m) continue;
    const spec = m[3].trim().replace(/\s/g, "");
    const pinned = isExactPin("PyPI", spec);
    out.push(dep("PyPI", normPypi(m[1]), spec, pinned ? spec.replace(/^=+/, "") : null, path, scope, pinned,
      pinned ? "manifest" : "unresolved"));
  }
  return out;
}

function npmLocked(lockText, yarnText) {
  const out = {};
  const add = (n, v) => (out[n] ||= []).push(v);
  if (lockText) {
    let data = {};
    try { data = JSON.parse(lockText); } catch { data = {}; }
    const pk = data.packages || {};
    for (const [key, info] of Object.entries(pk)) {
      if (key.startsWith("node_modules/") && !key.slice(13).includes("node_modules/") && info.version) add(key.slice(13), info.version);
    }
    if (!Object.keys(pk).length) {
      for (const [n, info] of Object.entries(data.dependencies || {})) if (info && info.version) add(n, info.version);
    }
  }
  if (yarnText) {
    let current = [];
    for (const line of yarnText.split(/\r?\n/)) {
      if (line && !/^[ #]/.test(line) && line.trimEnd().endsWith(":")) {
        current = line.trimEnd().slice(0, -1).split(",").map((s) => s.trim().replace(/^"|"$/g, ""))
          .map((s) => s.slice(0, s.lastIndexOf("@"))).filter(Boolean);
      }
      const m = line.match(/^\s+version:?\s+"?([^"\s]+)"?/);
      if (m && current.length) { current.forEach((n) => add(n, m[1])); current = []; }
    }
  }
  return out;
}

export function parsePackageJson(path, text, lockText, yarnText) {
  let data;
  try { data = JSON.parse(text); } catch { return []; }
  const locked = npmLocked(lockText, yarnText);
  const out = [];
  for (const [section, scope] of [["dependencies", "runtime"], ["optionalDependencies", "runtime"], ["devDependencies", "dev"]]) {
    for (let [name, spec] of Object.entries(data[section] || {})) {
      if (typeof spec !== "string") continue;
      spec = spec.trim();
      if (spec.startsWith("npm:")) {
        const alias = spec.slice(4), at = alias.lastIndexOf("@");
        [name, spec] = at > 0 ? [alias.slice(0, at), alias.slice(at + 1)] : [alias, "*"];
      }
      if (/^(file:|link:|git|http|workspace:|github:|[\w-]+\/[\w.-]+$)/.test(spec)) continue;
      const pinned = isExactPin("npm", spec);
      let version = null, resolution = "unresolved";
      const cands = locked[name] || [];
      if (cands.length) {
        const best = pickLocked(spec, cands);
        if (best) { version = best; resolution = "lockfile"; }
      }
      if (version === null && pinned) { version = spec.replace(/^[=v]+/, ""); resolution = "manifest"; }
      out.push(dep("npm", name, spec, version, path, scope, pinned, resolution));
    }
  }
  return out;
}

export function parseGoMod(path, text) {
  const out = [];
  let inBlock = false;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith("require (")) { inBlock = true; continue; }
    if (inBlock && line === ")") { inBlock = false; continue; }
    let body = null;
    if (inBlock) body = line;
    else if (line.startsWith("require ") && !line.includes("(")) body = line.slice(8);
    if (!body || body.startsWith("//")) continue;
    const parts = body.split("//")[0].trim().split(/\s+/);
    if (parts.length < 2) continue;
    out.push(dep("Go", parts[0], parts[1], parts[1].replace(/^v/, "").replace("+incompatible", ""), path,
      body.includes("// indirect") ? "indirect" : "runtime", true, "manifest"));
  }
  return out;
}

/**
 * A small TOML reader for the parts of Cargo.toml and Cargo.lock Repo Radar needs:
 * [tables], [[arrays of tables]], and key = "string" | { inline table } | true/false.
 */
export function readToml(text) {
  const root = {};
  let cur = root;
  const parseVal = (v) => {
    v = v.trim();
    if (v.startsWith('"')) return v.slice(1, v.indexOf('"', 1));
    if (v.startsWith("'")) return v.slice(1, v.indexOf("'", 1));
    if (v === "true" || v === "false") return v === "true";
    if (v.startsWith("{")) {
      const obj = {};
      for (const part of v.slice(1, v.lastIndexOf("}")).split(/,(?=(?:[^"]*"[^"]*")*[^"]*$)/)) {
        const i = part.indexOf("=");
        if (i > 0) obj[part.slice(0, i).trim().replace(/^"|"$/g, "")] = parseVal(part.slice(i + 1));
      }
      return obj;
    }
    return v;
  };
  const walk = (keys, arr) => {
    let o = root;
    keys.forEach((k, i) => {
      const last = i === keys.length - 1;
      if (last && arr) { (o[k] ||= []).push({}); o = o[k][o[k].length - 1]; return; }
      if (Array.isArray(o[k])) o = o[k][o[k].length - 1];
      else o = (o[k] ||= {});
    });
    return o;
  };
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s+#.*$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    let m;
    if ((m = line.match(/^\[\[([^\]]+)\]\]$/))) { cur = walk(m[1].split(".").map((s) => s.trim().replace(/^"|"$/g, "")), true); continue; }
    if ((m = line.match(/^\[([^\]]+)\]$/))) { cur = walk(m[1].split(/\.(?=(?:[^"]*"[^"]*")*[^"]*$)/).map((s) => s.trim().replace(/^"|"$/g, "")), false); continue; }
    const i = line.indexOf("=");
    if (i > 0) cur[line.slice(0, i).trim().replace(/^"|"$/g, "")] = parseVal(line.slice(i + 1));
  }
  return root;
}

export function parseCargoToml(path, text, lockText) {
  let data;
  try { data = readToml(text); } catch { return []; }
  const ws = (data.workspace || {}).dependencies || {};
  const locked = {};
  if (lockText) {
    try { for (const p of readToml(lockText).package || []) (locked[p.name] ||= []).push(p.version); } catch { /* ignore */ }
  }
  const tables = [];
  for (const [key, scope] of [["dependencies", "runtime"], ["build-dependencies", "runtime"], ["dev-dependencies", "dev"]]) {
    tables.push([data[key] || {}, scope]);
    for (const tgt of Object.values(data.target || {})) if (tgt && typeof tgt === "object") tables.push([tgt[key] || {}, scope]);
  }
  if (!data.package && Object.keys(ws).length) tables.push([ws, "runtime"]);
  const out = [], seen = new Set();
  for (const [table, scope] of tables) {
    for (let [name, spec] of Object.entries(table)) {
      let real = name;
      if (spec && typeof spec === "object") {
        if (spec.workspace) {
          const w = ws[name];
          spec = { ...(w && typeof w === "object" ? w : { version: w }), ...spec };
          delete spec.workspace;
        }
        if (("path" in spec && !("version" in spec)) || "git" in spec) continue;
        real = spec.package || name;
        spec = spec.version;
      }
      if (typeof spec !== "string" || seen.has(`${real}|${scope}`)) continue;
      seen.add(`${real}|${scope}`);
      let version = null, resolution = "unresolved";
      if (locked[real]) {
        const best = pickLocked(spec, locked[real]);
        if (best) { version = best; resolution = "lockfile"; }
      }
      const pinned = isExactPin("crates.io", spec);
      if (version === null && pinned) { version = spec.replace(/^[=\s]+/, ""); resolution = "manifest"; }
      out.push(dep("crates.io", real, spec, version, path, scope, pinned, resolution));
    }
  }
  return out;
}

export function parsePom(path, text) {
  const strip = (s) => s.replace(/<!--[\s\S]*?-->/g, "");
  const xml = strip(text);
  const tag = (src, t) => { const m = src.match(new RegExp(`<${t}>\\s*([^<]*?)\\s*</${t}>`)); return m ? m[1] : null; };
  const block = (src, t) => { const m = src.match(new RegExp(`<${t}>([\\s\\S]*?)</${t}>`)); return m ? m[1] : null; };
  const props = {};
  const pb = block(xml, "properties");
  if (pb) for (const m of pb.matchAll(/<([\w.-]+)>\s*([^<]*?)\s*<\/\1>/g)) props[m[1]] = m[2];
  const noDeps = xml.replace(/<dependencies>[\s\S]*?<\/dependencies>/g, "").replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, "").replace(/<build>[\s\S]*?<\/build>/g, "");
  const parent = block(noDeps, "parent");
  const pver = tag(noDeps.replace(/<parent>[\s\S]*?<\/parent>/, ""), "version") || (parent && tag(parent, "version"));
  if (pver && !props["project.version"]) props["project.version"] = pver;
  const subst = (v) => {
    for (let i = 0; i < 5 && v && v.includes("${"); i++) v = v.replace(/\$\{([^}]+)\}/g, (all, k) => props[k] ?? all);
    return v;
  };
  const managed = {};
  const dm = block(xml, "dependencyManagement");
  if (dm) for (const m of dm.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    managed[`${tag(m[1], "groupId")}:${tag(m[1], "artifactId")}`] = subst(tag(m[1], "version"));
  }
  const top = xml.replace(/<dependencyManagement>[\s\S]*?<\/dependencyManagement>/g, "").replace(/<build>[\s\S]*?<\/build>/g, "").replace(/<profiles>[\s\S]*?<\/profiles>/g, "");
  const ds = block(top, "dependencies");
  const out = [];
  if (!ds) return out;
  for (const m of ds.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const g = subst(tag(m[1], "groupId")), a = subst(tag(m[1], "artifactId"));
    if (!g || !a) continue;
    const name = `${g}:${a}`;
    const spec = subst(tag(m[1], "version")) || managed[name] || "";
    const scope = ["test", "provided"].includes(tag(m[1], "scope") || "") ? "dev" : "runtime";
    const ok = !!spec && !spec.includes("${") && !/^[[(]/.test(spec);
    out.push(dep("Maven", name, spec, ok ? spec : null, path, scope, ok, ok ? "manifest" : "unresolved"));
  }
  return out;
}

/** Parse one manifest. `siblings` maps lockfile names in the same folder to their text. */
export function parseManifest(path, text, siblings = {}) {
  const name = base(path);
  if (name === "package.json") return parsePackageJson(path, text, siblings["package-lock.json"], siblings["yarn.lock"]);
  if (name === "go.mod") return parseGoMod(path, text);
  if (name === "Cargo.toml") return parseCargoToml(path, text, siblings["Cargo.lock"]);
  if (name === "pom.xml") return parsePom(path, text);
  if (isManifest(path)) return parseRequirements(path, text);
  return [];
}
