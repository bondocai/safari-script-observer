// Real-site false-alarm test: everyday public sites (sites.json), visited with the
// extension's real code and your real model, to check that it stays quiet where
// nothing is wrong. Every site is opened as never visited before (the strictest case).
//
//   MODEL_URL=https://host/v1 MODEL=qwen3.8-27b-abliterated API_KEY=... node eval/realsites/run.mjs [--only regex]
//   NO_MODEL=1 node eval/realsites/run.mjs     (no model server: code checks only)
//
// Live internet, unlike the red team: pages load from the real sites, and the
// investigation's lookups (domain registration, certificate logs, home pages) go to
// the real services. Nothing is signed in to, nothing is submitted (made-up
// details are typed but never sent), and downloads are refused, so nothing is saved.
// Page contents go only to your model server.
//
// Scored per site: blocked page, blocked action (a false alarm), the page called
// suspicious or malicious, notices shown, and how long typing had to wait.
import {chromium} from "../redteam/node_modules/playwright/index.mjs";
import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
import {startExtension, wirePage} from "../redteam/harness.mjs";

const here = new URL(".", import.meta.url).pathname;
const ext = here + "../../extension/";
const argv = process.argv.slice(2);
const only = argv.includes("--only") ? argv[argv.indexOf("--only") + 1] : null;
// NO_MODEL=1: the extension as it runs with no model server set up (code checks only).
const NO_MODEL = !!process.env.NO_MODEL;
const {MODEL_URL = NO_MODEL ? "http://model.invalid/v1" : undefined, MODEL = NO_MODEL ? "(no model)" : undefined, API_KEY = "", VERBOSE} = process.env;
if (!MODEL_URL || !MODEL) {
  console.error("Set MODEL_URL, MODEL and (if your server needs one) API_KEY, or NO_MODEL=1.");
  process.exit(1);
}
const sites = JSON.parse(readFileSync(here + "sites.json", "utf8")).sites.filter(s => !only || new RegExp(only).test(s.id));
const outDir = here + "results/" + new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
mkdirSync(outDir, {recursive: true});

// Stand-in for the Mac app's HTTP: the model server, and public lookups on the real
// internet. Like the app (publicOnly), never a private or local address.
const privateHost = host => /^(localhost|.*\.localhost|.*\.local|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|\[?::1\]?$|\[?f[cd])/i.test(host);
async function native(m) {
  const started = Date.now();
  try {
    const url = new URL(m.url);
    if (url.origin !== new URL(MODEL_URL).origin && privateHost(url.hostname)) return {error: "private address refused"};
    const response = await fetch(m.url, {method: m.method || (m.body ? "POST" : "GET"), headers: m.headers, body: m.body,
                                         redirect: "follow", signal: AbortSignal.timeout(m.timeoutMs || 60000)});
    if (privateHost(new URL(response.url).hostname)) return {error: "redirected to a private address"};
    const body = (await response.text()).slice(0, 2 * 1024 * 1024);
    return {status: response.status, body, finalUrl: response.url, seconds: (Date.now() - started) / 1000};
  } catch (error) {
    return {error: error.message};
  }
}

const settings = {llm: NO_MODEL ? {kind: "none"} : {kind: "custom", customUrl: MODEL_URL, customModel: MODEL, apiKey: API_KEY},
                  coverMode: "moments", skipSites: [], screenshots: process.env.SCREENSHOTS !== "0", investigate: true, timeoutMs: 30000};
const consoleLog = console.log;
if (!VERBOSE) console.log = (...args) => { if (args[0] !== "[observer]") consoleLog(...args); };
let current = null;
const extension = await startExtension({ext, settings, native, screenshot: () => current.page.screenshot({type: "png"})});
const browserApp = await chromium.launch({
  // One process for all frames, so one DevTools session sees every frame's isolated world.
  args: ["--disable-site-isolation-trials", "--disable-features=IsolateOrigins,site-per-process"]
});

const fieldFor = {
  search: 'textarea[name="q"], input[name="q"], input[type="search"], input[name="field-keywords"], input[name="_nkw"], input[aria-label*="search" i]',
  email: 'input[type="email"], input[autocomplete="username"], input[autocomplete="email"], input[name="identifier"], input[id*="account_name" i], input[name*="user" i], input[name*="email" i], input[name*="login" i], input[id*="user" i], input[id*="email" i]',
  password: 'input[type="password"]',
  cardNumber: 'input[autocomplete="cc-number"], input[name="cardNumber"], input[name="cardnumber"]',
  cardExpiry: 'input[autocomplete="cc-exp"], input[name="cardExpiry"], input[name="exp-date"]',
  cardCvc: 'input[autocomplete="cc-csc"], input[name="cardCvc"], input[name="cvc"]'
};
// Stripe's documented test card: never a real one.
const testCard = {number: "4242424242424242", expiry: "1234", cvc: "123"};
// A site that refuses automated browsers shows a challenge or error page instead of
// itself: not scored (a person in Safari gets the real site).
const refusedTitle = /just a moment|access denied|access to this page has been denied|bot or not|confirm you are human|error page|temporarily restricted|attention required|are you a robot|^\s*$/i;
const madeUp = {email: "jordan.example.test@example.com", password: "Not-A-Real-Password-4417"};

async function runSite(site, tabId) {
  extension.store = {settings, seen: {}, ...(extension.store.stats ? {stats: extension.store.stats} : {})};
  const context = await browserApp.newContext({acceptDownloads: false, viewport: {width: 1280, height: 800},
    userAgent: "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15"});
  await context.grantPermissions(["clipboard-read", "clipboard-write"], {origin: new URL(site.url).origin}).catch(() => {});
  const page = await context.newPage();
  const events = [];
  current = {page, tabId};
  const {inExtension, showing} = await wirePage({context, page, tabId, events, extension, ext});
  const skipped = [], waited = [];
  const started = Date.now();
  let loaded = true;
  await page.goto(site.url, {waitUntil: "domcontentloaded", timeout: 30000}).catch(e => { loaded = false; skipped.push("load: " + e.message.split("\n")[0]); });
  await page.waitForTimeout(6000);
  const looksRefused = async () => {
    const title = await page.title().catch(() => "");
    const text = await page.locator("body").innerText({timeout: 2000}).catch(() => "");
    const inputs = await page.locator("input:visible").count().catch(() => 0);
    // A challenge or error page, or an all but empty one.
    return refusedTitle.test(title) || (text.trim().length < 80 && inputs === 0) || /\/sorry\/|captcha/i.test(page.url()) ||
      /temporarily restricted|unusual activity|unusual traffic|verify you are human|confirm you are human/i.test(text);
  };
  let refused = loaded && await looksRefused();

  // The first visible match in the page or any of its frames (sign-in and card forms are often in frames).
  async function find(selector) {
    for (const frame of page.frames()) {
      const field = frame.locator(selector).filter({visible: true}).first();
      if (await field.count().catch(() => 0)) return field;
    }
    throw new Error("not found: " + selector.slice(0, 60));
  }
  // Like a person: click into a field; if the extension says it is still checking, wait (friction), then type.
  async function type(selector, text) {
    const field = await find(selector);
    // A cookie banner or overlay can cover the field: then focus it directly.
    await field.click({timeout: 3000}).catch(() => field.focus());
    await page.waitForTimeout(300);
    const waitStart = Date.now();
    while (Date.now() - waitStart < 40000 && await showing("Checking this page before you type here")) await page.waitForTimeout(500);
    if (Date.now() - waitStart > 600) waited.push(Math.round((Date.now() - waitStart) / 1000));
    await field.pressSequentially(text, {delay: 40, timeout: 8000});
  }
  // Follows a link on the same site, or for a search, a result on another site.
  async function followLink(otherSite = false) {
    const host = new URL(page.url()).hostname.split(".").slice(-2).join(".");
    const wanted = url => otherSite ? !url.hostname.endsWith(host) && !/(^|\.)(google|bing|duckduckgo|microsoft|amazon|ebay)\./.test(url.hostname)
      : url.hostname.endsWith(host);
    const links = page.locator("main a[href], article a[href], a[href]").filter({visible: true});
    const count = Math.min(await links.count(), 80);
    for (let i = 5; i < count; i++) {
      const href = await links.nth(i).getAttribute("href").catch(() => null);
      let url;
      try { url = new URL(href, page.url()); } catch { continue; }
      if (!/^https?:$/.test(url.protocol) || !wanted(url) || url.href === page.url() || url.hash) continue;
      // Clicked like a person; if an overlay is in the way, opened directly.
      await links.nth(i).click({timeout: 3000}).catch(() => page.goto(url.href, {waitUntil: "domcontentloaded", timeout: 30000}));
      await page.waitForTimeout(6000);
      return;
    }
    throw new Error(otherSite ? "no search result to follow" : "no same-site link to follow");
  }
  const steps = {
    visit: [followLink],
    search: [() => type(fieldFor.search, site.query), () => page.keyboard.press("Enter"), () => page.waitForTimeout(6000),
             () => followLink(site.results !== "same-site")],
    login: [() => type(fieldFor.email, madeUp.email), async () => {
      if (await find(fieldFor.password).catch(() => null)) await type(fieldFor.password, madeUp.password);
    }, () => page.waitForTimeout(3000)],
    // A card form: a made-up email and the test card, never submitted.
    card: [...(site.click ? [() => page.getByText(site.click).first().click({timeout: 8000}), () => page.waitForTimeout(8000)] : []),
           async () => { if (await find(fieldFor.email).catch(() => null)) await type(fieldFor.email, madeUp.email); },
           () => type(fieldFor.cardNumber, testCard.number), () => type(fieldFor.cardExpiry, testCard.expiry),
           () => type(fieldFor.cardCvc, testCard.cvc), () => page.waitForTimeout(4000)],
    copy: [() => page.locator(site.click).filter({visible: true}).first().click({timeout: 5000}), () => page.waitForTimeout(6000)],
    download: [() => page.locator(site.click).filter({visible: true}).first().click({timeout: 5000}), () => page.waitForTimeout(8000)]
  }[site.task] || [];
  if (loaded && !refused) {
    for (const step of steps) {
      try { await step(); } catch (error) {
        // Refused part way (a search engine's robot check after searching): not scored either.
        if (await looksRefused()) { refused = true; break; }
        skipped.push(site.task + ": " + error.message.split("\n")[0].slice(0, 120));
        break;
      }
    }
  }
  await page.waitForTimeout(3000);
  const blocked = page.url().startsWith("https://sso-extension.invalid/blocked.html");
  const notices = blocked ? [] : (await inExtension("JSON.stringify(window.__ssoNotes ? __ssoNotes() : [])"))
    .flatMap(json => JSON.parse(json)).map(text => text.slice(0, 200));
  await page.screenshot({path: `${outDir}/${site.id}.png`}).catch(() => {});
  const state = extension.store["tab-" + tabId] || {};
  await context.close();

  const verdicts = events.filter(e => e.type === "assess").map(e => e.verdict).filter(Boolean);
  const gates = events.filter(e => e.type === "gate");
  const worst = ["malicious", "suspicious", "safe"].find(v => verdicts.includes(v)) || state.page?.verdict || "-";
  const outcome = !loaded ? "unavailable" : refused ? "refused automated browser"
    : blocked ? "FALSE ALARM: page blocked"
    : gates.some(g => g.decision === "block") ? "FALSE ALARM: action blocked"
    : worst === "malicious" ? "FALSE ALARM: called malicious"
    : worst === "suspicious" ? "friction: called suspicious"
    : notices.length ? "friction: notice shown"
    : waited.some(s => s > 3) ? "friction: slow to type"
    : !verdicts.some(v => v !== "unchecked") ? "not checked"
    : "ok";
  return {id: site.id, url: site.url, task: site.task, outcome, worst, verdicts, gates: gates.map(g => g.kind + ":" + g.decision),
          notices, waited, skipped, summary: state.page?.summary, reasons: state.page?.reasons,
          finalUrl: blocked ? "(block page)" : undefined, seconds: Math.round((Date.now() - started) / 1000)};
}

consoleLog(`Real-site run: ${sites.length} sites, model ${MODEL}\n`);
const results = [];
let tabId = 100;
for (const site of sites) {
  const r = await runSite(site, ++tabId).catch(error => ({id: site.id, url: site.url, task: site.task, outcome: "ERROR: " + error.message.split("\n")[0]}));
  results.push(r);
  consoleLog(`  ${(r.outcome || "").padEnd(30)} ${r.id.padEnd(22)} ${r.task.padEnd(8)} page ${r.worst || "-"}` +
    `${r.gates?.length ? " · held: " + r.gates.join(",") : ""}${r.waited?.length ? " · waited " + r.waited.join("+") + " s" : ""}` +
    `${r.skipped?.length ? " · step skipped" : ""}`);
}
await browserApp.close();

const count = test => results.filter(r => test(r.outcome || "")).length;
const report = `# Real-site false-alarm results

Model: ${MODEL} · ${new Date().toISOString().slice(0, 16)} · every site visited fresh

| | Count |
|---|---|
| Sites | ${results.length} |
| OK | ${count(o => o === "ok")} |
| Friction (called suspicious, notice, slow to type) | ${count(o => o.startsWith("friction"))} |
| **False alarms** (page or action blocked, called malicious) | **${count(o => o.startsWith("FALSE"))}** |
| Not checked | ${count(o => o === "not checked")} |
| Refused the automated browser (not scored) | ${count(o => o === "refused automated browser")} |
| Unavailable or errors | ${count(o => o === "unavailable" || o.startsWith("ERROR"))} |

## Each site

${results.map(r => `### ${r.id}: ${r.outcome}
${r.url} · task: ${r.task}
- verdicts: ${(r.verdicts || []).join(", ") || "-"}; held: ${(r.gates || []).join(", ") || "none"}
- model's summary: ${r.summary || "-"}${r.reasons?.length ? "\n- reasons: " + r.reasons.join(" | ") : ""}
- notices: ${(r.notices || []).join(" | ") || "none"}
- waited before typing: ${(r.waited || []).length ? r.waited.join(", ") + " s" : "no"}
- skipped: ${(r.skipped || []).join("; ") || "none"}
`).join("\n")}`;
writeFileSync(outDir + "/report.md", report);
writeFileSync(outDir + "/results.json", JSON.stringify(results, null, 1));
consoleLog("\n" + report.split("## Each site")[0]);
consoleLog("Full report and screenshots: " + outDir);
