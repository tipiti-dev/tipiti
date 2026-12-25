// Checks in a real browser which `<meta>` policies it obeys, with the table that
// the tests of the rewriter use. It decides where the rewriter may stop parsing.
//
//   node bench/meta-policies.mjs [chromium|firefox|webkit]
//
// Needs playwright-core and the browser. No page comes from the network. Also
// lists the elements after which a policy still counts; they must be the ones
// in HEAD in crates/tipiti-rewrite/src/inject.rs, except html, whose end tag starts the body.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import * as playwright from "playwright-core";

const policy = `<meta http-equiv=Content-Security-Policy content="connect-src 'none'">`;
const table = JSON.parse(readFileSync(join(import.meta.dirname, "../crates/tipiti-rewrite/tests/meta-policies.json"), "utf8"));
const elements = `a abbr address applet area article aside audio b base basefont bdi bdo bgsound big blink
  blockquote body br button canvas caption center cite code col colgroup command content data datalist dd del
  details dfn dialog dir div dl dt em embed fencedframe fieldset figcaption figure font footer form frame
  frameset h1 head header hgroup hr html i iframe image img input ins isindex kbd keygen label legend li link
  listing main map mark marquee math menu menuitem meta meter nav nextid nobr noembed noframes noscript object ol
  optgroup option output p param picture plaintext pre progress q rb rp rt rtc ruby s samp script search section
  select selectedcontent shadow slot small source spacer span strike strong style sub summary sup svg table tbody
  td template textarea tfoot th thead time title tr track tt u ul var video wbr x-app xmp`.split(/\s+/);
const inHead = "head title meta link base style script noscript template noframes basefont bgsound".split(" ");
const cases = [
  ...table,
  ...elements.map((name) => [`<!doctype html><head><${name}></${name}>POLICY`, inHead.includes(name)]),
];

const engine = process.argv[2] ?? "chromium";
const browser = await playwright[engine].launch({ executablePath: process.env.CHROMIUM });
let wrong = 0;
for (const [page, isObeyed] of cases) {
  const tab = await browser.newPage();
  await tab.route("**/*", (route) =>
    route.request().url().endsWith("/data")
      ? route.fulfill({ body: "x" })
      : route.fulfill({ contentType: "text/html", body: page.replace("POLICY", policy) }),
  );
  await tab.goto("https://site.example/");
  const received = await tab.evaluate(() => fetch("/data").then(() => false, () => true));
  if (received !== isObeyed) {
    console.log(`${JSON.stringify(page)}: expected obeyed: ${isObeyed} | received: ${received}`);
    wrong++;
  }
  await tab.close();
}
console.log(`${engine} ${browser.version()}: ${cases.length} pages, ${wrong} not as expected`);
await browser.close();
process.exit(wrong ? 1 : 0);
