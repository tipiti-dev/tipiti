// Renders real sites in Chromium, directly and through an inspecting Tipiti,
// and compares the two. Contacts every site in the list, so run it by hand.
//
//   node bench/render-sites.mjs <tipitid> [--record]
//
// Needs playwright-core and a Chromium; set CHROMIUM to its path if Playwright
// does not find one. Sites change all the time, so nothing is compared with
// old content: the direct visit is the reference, and bench/sites-rendered.json
// only records which sites worked. Fails when one of those is broken now.
import { spawn } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { chromium } from "playwright-core";

const directory = import.meta.dirname;
const recordPath = join(directory, "sites-rendered.json");
const [program, option] = process.argv.slice(2);
if (!program || (option && option !== "--record")) {
  console.error("usage: node bench/render-sites.mjs <tipitid> [--record]");
  process.exit(2);
}

const work = mkdtempSync(join(tmpdir(), "tipiti-sites-"));
writeFileSync(
  join(work, "tipiti.toml"),
  `[dns]
bind = ["127.0.0.1"]
port = 5453
[panel]
bind = ["127.0.0.1"]
[proxy]
enabled = true
bind = ["127.0.0.1"]
default_exclusions = false
[enroll]
bind = ["127.0.0.1"]
[[filter.list]]
id = "easylist"
url = "https://easylist.to/easylist/easylist.txt"
[[device]]
id = "test"
match = ["127.0.0.1"]
policy = "default"
level = "inspect"
`,
);
const daemon = spawn(resolve(program), ["--config", "tipiti.toml", "--data", "data"], { cwd: work, stdio: "ignore" });

async function proxyStatus() {
  const { token } = JSON.parse(readFileSync(join(work, "data/local.json"), "utf8"));
  const headers = { authorization: `Bearer ${token}` };
  return (await fetch("http://127.0.0.1:8053/api/v1/proxy", { headers })).json();
}

/** One visit: what a person would notice when a page is broken. */
async function visit(browser, site, proxy) {
  const context = await browser.newContext({
    ...(proxy && { proxy: { server: proxy } }),
    // The test CA is not installed in the browser.
    ignoreHTTPSErrors: true,
    locale: "en-US",
    viewport: { width: 1280, height: 900 },
  });
  try {
    const page = await context.newPage();
    let errors = 0;
    page.on("pageerror", () => errors++);
    const response = await page.goto(`https://${site}/`, { waitUntil: "domcontentloaded", timeout: 30_000 });
    await page.waitForLoadState("load", { timeout: 10_000 }).catch(() => {});
    await sleep(2000);
    const seen = await page.evaluate(() => ({
      title: document.title.length > 0,
      text: document.body?.innerText.length ?? 0,
      images: [...document.images].filter((image) => image.naturalWidth > 1).length,
    }));
    return { status: response?.status() ?? 0, title: seen.title, text: seen.text, images: seen.images, errors };
  } catch (error) {
    return { status: 0, title: false, text: 0, images: 0, errors: 0, failure: String(error.message).split("\n")[0] };
  } finally {
    await context.close();
  }
}

/** Filtering removes some text and images, but not half of a page. */
function judge(direct, through) {
  if (direct.status === 0 || direct.status >= 400) return "unavailable";
  if (through.status === 0 || through.status >= 400) return "broken";
  if (direct.title && !through.title) return "broken";
  return through.text >= direct.text / 2 && through.images >= Math.floor(direct.images / 3) ? "works" : "broken";
}

let failed = false;
try {
  for (let attempt = 0; ; attempt++) {
    const status = await proxyStatus().catch(() => null);
    // The engine is ready when its rules are counted.
    if (status && JSON.stringify(status).match(/"rules":[1-9]/)) break;
    if (attempt > 120) throw new Error(`proxy status: ${JSON.stringify(status)} | expected: rules in use`);
    await sleep(500);
  }
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM });
  const sites = readFileSync(join(directory, "sites.txt"), "utf8").split("\n").filter(Boolean);
  const results = {};
  for (const site of sites) {
    let direct, through, verdict;
    // Sites vary between visits, so one bad comparison is repeated.
    for (let attempt = 0; attempt < 3 && verdict !== "works"; attempt++) {
      direct = await visit(browser, site);
      through = await visit(browser, site, "http://127.0.0.1:8080");
      verdict = judge(direct, through);
    }
    results[site] = verdict;
    const show = (v) => `${v.status} text ${v.text} images ${v.images} errors ${v.errors}`;
    console.log(`${site.padEnd(28)} ${verdict.padEnd(12)} direct: ${show(direct)} | through: ${show(through)}`);
    if (direct.failure || through.failure) console.log(`  ${direct.failure ?? ""} | ${through.failure ?? ""}`);
  }
  await browser.close();
  // Without this, a proxy that only passes traffic on would look perfect.
  const inspected = Number(JSON.stringify(await proxyStatus()).match(/"inspected":(\d+)/)?.[1]);
  if (!(inspected >= sites.length)) {
    throw new Error(`inspected connections: ${inspected} | expected: at least ${sites.length}`);
  }
  console.log(`inspected connections: ${inspected}`);
  const count = (verdict) => Object.values(results).filter((v) => v === verdict).length;
  console.log(`works: ${count("works")}, broken: ${count("broken")}, unavailable without Tipiti: ${count("unavailable")}`);
  if (option === "--record") {
    writeFileSync(recordPath, `${JSON.stringify(results, null, 2)}\n`);
  } else {
    const recorded = JSON.parse(readFileSync(recordPath, "utf8"));
    const lost = Object.keys(recorded).filter((site) => recorded[site] === "works" && results[site] === "broken");
    failed = lost.length > 0;
    console.log(failed ? `worked before: ${lost.join(", ")}` : "no regression against the record");
  }
} finally {
  daemon.kill();
}
process.exit(failed ? 1 : 0);
