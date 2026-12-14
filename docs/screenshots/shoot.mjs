// Screenshots of Repo Radar Web scanning real repositories. api.osv.dev, api.github.com and the
// Scorecard API are not reachable from the build machine, so OSV answers come from the local
// copy of OSV's official export (osv_shim.py), GitHub's API is refused as it would be when
// rate limited, and raw files are fetched for real. The page shows both limits in its
// "could not check" box.
import chromium from "/home/user/shots/node_modules/@sparticuz/chromium/build/index.js";
import { chromium as pw } from "/home/user/shots/node_modules/playwright/index.mjs";
const [repo, lang, out, section] = process.argv.slice(2);
const browser = await pw.launch({ executablePath: await chromium.executablePath(), args: chromium.args, headless: true });
const page = await browser.newPage({ viewport: { width: 1280, height: 900 }, deviceScaleFactor: 2 });
await page.route("**/*", async (route) => {
  const u = new URL(route.request().url());
  if (u.host === "api.osv.dev") {
    const res = await fetch(`http://127.0.0.1:8787${u.pathname}`, { method: route.request().method(), body: route.request().postData() || undefined });
    return route.fulfill({ status: res.status, body: Buffer.from(await res.arrayBuffer()), headers: { "content-type": "application/json", "access-control-allow-origin": "*" } });
  }
  if (u.host === "raw.githubusercontent.com") {
    const res = await fetch(`http://127.0.0.1:8787/raw${u.pathname}`);
    return route.fulfill({ status: res.status, body: Buffer.from(await res.arrayBuffer()), headers: { "content-type": "text/plain", "access-control-allow-origin": "*" } });
  }
  if (u.host === "api.github.com") return route.fulfill({ status: 403, body: '{"message":"API rate limit exceeded"}', headers: { "content-type": "application/json", "access-control-allow-origin": "*" } });
  if (u.host === "127.0.0.1:8080" || u.host === "localhost:8080") return route.continue();
  return route.abort();
});
await page.goto("http://127.0.0.1:8080/", { waitUntil: "load" });
if (repo !== "-") {
  await page.fill("#repo-input", repo);
  await page.selectOption("#lang", lang);
  await page.click("#scan-button");
  await page.waitForFunction(() => !document.querySelector("#results").hidden || /stopped/.test(document.querySelector("#scan-status").textContent), null, { timeout: 120000 });
}
await page.waitForTimeout(500);
if (section) await (await page.$(section)).screenshot({ path: out });
else await page.screenshot({ path: out, fullPage: true });
console.log(await page.textContent("#scan-status"));
await browser.close();
