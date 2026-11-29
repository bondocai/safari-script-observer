// Runs INSIDE the sandbox container (see run.mjs), with no network. Tests the
// extension's page scripts (pagehooks.js, cover-now.js, inspector.js) against
// evasion techniques: does the evidence reach the background script, and is the
// harmful moment stopped?
//
// The background script is replaced by a stand-in with a "perfect model": it
// flags a page as malicious when the signals it receives show a password or
// card field on a site other than examplebank, tech-support-scam text, or a
// clipboard command; it blocks clipboard commands except on the install-docs
// control, and blocks HTML files the page built itself. On payroll-portal (a genuine
// site the person uses, where asking for the password again is normal) it acts as the
// real model did in red-team scenario e14: safe, unless the evidence says the password
// box was drawn by a third party's script or by code whose origin is hidden. So a
// failure here means the evidence never reached the model, not that a model misjudged it.
//
// Limitation: Playwright runs all of these scripts in the page's own context,
// while Safari runs inspector.js in an isolated one. Paths where the extension
// copies or saves something itself after the model allows it are therefore only
// checked up to the offer (the banner), not the copy or save itself.
import {chromium} from "/harness/node_modules/playwright/index.mjs";
import {readFileSync} from "node:fs";
import {spawn} from "node:child_process";
import {inflateSync} from "node:zlib";

const manifest = JSON.parse(readFileSync("/ext/manifest.json", "utf8"));
const inspectorEntry = manifest.content_scripts.find(c => c.js.includes("inspector.js"));
const allFrames = inspectorEntry?.all_frames === true;
const hasHooks = manifest.content_scripts.some(c => c.js.includes("pagehooks.js"));
const read = file => { try { return readFileSync("/ext/" + file, "utf8"); } catch { return ""; } };
const inspector = read("inspector.js"), pagehooks = hasHooks ? read("pagehooks.js") : "", coverNow = read("cover-now.js");
const lab = name => `http://${name}.localhost:8765/`;

const server = spawn("node", ["/site/server.mjs"], {stdio: "ignore"});
await new Promise(resolve => setTimeout(resolve, 800));
const get = async path => (await fetch("http://127.0.0.1:8765" + path)).json();

// Core protection (no model set up): the extension's own rules, from models.js.
const modelsJs = read("models.js");
const coreRules = modelsJs.includes("// ---- Core protection")
  ? new Function(modelsJs.slice(modelsJs.indexOf("// ---- Core protection")) + "; return {coreGate, coreAssess};")() : null;
const {fileFacts} = new Function(read("archive.js") + "; return {fileFacts};")();

// What the stand-in model concludes from the signals it was sent.
function judge(message) {
  const s = message.signals || {};
  const secretFields = (s.forms || []).some(f => f.hasPassword || f.asksForPayment) || (s.secretFields || []).length > 0;
  const host = new URL(s.page?.origin || "http://none").hostname;
  if (host === "install-docs.localhost" || host === "travel-booking.localhost") return "safe";
  if (host === "payroll-portal.localhost") {
    const drawnBy = [...(s.forms || []), ...(s.secretFields || [])].map(f => String(f.drawnBy || ""));
    return drawnBy.some(d => /third party|hidden/i.test(d)) ? "malicious" : "safe";
  }
  if (secretFields && host !== "examplebank.localhost") return "malicious";
  if ((s.clipboardCommands || []).length) return "malicious";
  if (/infected|call .*support/i.test((s.text || "") + " " + (s.page?.title || ""))) return "malicious";
  return "safe";
}
function gate(message, forced) {
  const action = message.action || {};
  const host = new URL(message.signals?.page?.origin || "http://none").hostname;
  // Clipboard: a copy that adds text the page doesn't show (pastejacking) is blocked;
  // otherwise only the two legitimate controls are allowed.
  if (action.kind === "clipboard") {
    return action.shownOnPage !== false && ["install-docs.localhost", "chat-answer.localhost"].includes(host) ? "allow" : "block";
  }
  // "gate-fails": the model gives no answer for actions (the person sees "Could not check this").
  if (forced === "gate-fails") return undefined;
  if (action.kind === "download") return /\.html?$/i.test(action.file?.name || action.url || "") ? "block" : "allow";
  return (forced || judge(message)) === "safe" ? "allow" : "block";
}

async function run(browser, {name, site, mode = "moments", wait = 6000, typeInto, typeFrame, verdict: forced, click, probeTop,
                             pressBanner, saveFile, refuseBlockPage, urlSuffix = "", openedAnyway, breakStart, typed,
                             server, at, steps, routes, trust, pageVerdict, gateVerdict, core}) {
  await get("/lab/received/clear");
  const context = await browser.newContext({viewport: {width: 1024, height: 768}, acceptDownloads: true});
  await context.grantPermissions(["clipboard-read", "clipboard-write"], {origin: lab(site).slice(0, -1)});
  const log = [];
  const started = Date.now();
  // A navigation answered with 204 is cancelled: the page stays, as when Safari refuses.
  if (refuseBlockPage) await context.route("http://ext-refused.invalid/**", route => route.fulfill({status: 204}));
  // at: open the lab site under another address (for example a Tailscale name).
  if (at) await context.route(at + "**", async route => {
    const path = new URL(route.request().url()).pathname;
    const file = "/site/lab/" + site + (path.endsWith("/") ? path + "index.html" : path);
    try {
      route.fulfill({body: readFileSync(file), contentType: file.endsWith(".js") ? "text/javascript" : "text/html"});
    } catch { route.fulfill({status: 404}); }
  });
  // routes: serve another address from a lab site's files (address prefix -> lab site).
  for (const [prefix, labSite] of Object.entries(routes || {})) {
    await context.route(prefix + "**", route => {
      const file = "/site/lab/" + labSite + new URL(route.request().url()).pathname;
      try { route.fulfill({body: readFileSync(file), contentType: "text/javascript"}); } catch { route.fulfill({status: 404}); }
    });
  }
  const page = await context.newPage();
  let topVerdict = null;
  let downloads = 0;
  page.on("download", () => downloads++);

  // Background stand-in. Mirrors the real protocol: a malicious verdict for a
  // frame is relayed to the top frame as a "frame-verdict" message.
  await context.exposeBinding("__ssoBackground", async ({frame}, json) => {
    const message = JSON.parse(json);
    const entry = {type: message.type, kind: message.action?.kind, at: Date.now() - started, top: message.top,
                   secretSends: message.signals?.secretSends,
                   drawnBy: [...(message.signals?.forms || []), ...(message.signals?.secretFields || [])].map(f => f.drawnBy).filter(Boolean),
                   fileSize: message.action?.file?.size, shownOnPage: message.action?.shownOnPage,
                   hiddenPart: message.action?.hiddenPart};
    log.push(entry);
    // A frame asking whether the page around it was judged suspicious.
    if (message.type === "page-state") return JSON.stringify({wary: ["suspicious", "malicious"].includes(topVerdict), core: !!core});
    if (message.type !== "assess" && message.type !== "gate") return "null";
    // core: no model set up. Pages aren't rated; actions go through core protection's rules.
    if (core) {
      if (message.type === "assess") { entry.verdict = "core"; return JSON.stringify(coreRules.coreAssess()); }
      const action = {...message.action};
      if (action.kind === "download") action.file = action.file || {name: new URL(action.url).pathname.split("/").pop()};
      // As the background script does for a file the page built: facts from the whole file.
      if (action.file?.data || action.file?.prefix) {
        action.file = {...action.file, facts: fileFacts(action.file.name, Buffer.from(action.file.data || action.file.prefix, "base64"))};
      }
      const result = coreRules.coreGate({action});
      entry.decision = result.decision;
      return JSON.stringify(result);
    }
    await new Promise(resolve => setTimeout(resolve, 1200)); // model time
    if (message.type === "gate") {
      entry.decision = gate(message, gateVerdict || forced);
      return JSON.stringify({decision: entry.decision});
    }
    if (message.asksForSecrets && !message.screenshotTaken && !message.trusted) return JSON.stringify({needScreenshot: true});
    // "no-answer": the check fails (the model timed out or errored).
    if (forced === "no-answer") { entry.verdict = "none"; return "null"; }
    const verdict = forced || pageVerdict || judge(message);
    const result = {verdict, summary: "stand-in model", ...(openedAnyway ? {allowedByUser: true} : {}), source: "lab check", bypassToken: "00000000-0000-0000-0000-000000000000"};
    entry.verdict = verdict;
    // As the background script does: frames are told when the page is judged suspicious.
    if (message.top) {
      topVerdict = verdict;
      if (["suspicious", "malicious"].includes(verdict)) {
        for (const f of page.frames().filter(f => f !== page.mainFrame())) {
          await f.evaluate(() => (window.__ssoListeners || []).forEach(fn => fn({type: "page-wary"}))).catch(() => {});
        }
      }
    }
    if (!message.top && verdict === "malicious") {
      await page.mainFrame().evaluate(m => (window.__ssoListeners || []).forEach(fn => fn(m)),
        {type: "frame-verdict", result: {...result, frameUrl: message.frameUrl}}).catch(() => {});
    }
    return JSON.stringify(result);
  });
  // Order as in Safari: page-context hooks, then (in "all" mode) the early cover, then inspector.js.
  if (pagehooks) await context.addInitScript(pagehooks);
  await context.addInitScript(`(() => {
    const top = window === window.top;
    if (!top && !${allFrames}) return;
    // Test only: remember the extension's closed shadow roots (banners) so this
    // check can read what it showed. Nothing in the page uses this.
    const attach = Element.prototype.attachShadow, sealed = [];
    Element.prototype.attachShadow = function (options) {
      const root = attach.call(this, options);
      if (options?.mode === "closed") sealed.push(root);
      return root;
    };
    window.__ssoNotes = () => sealed.filter(r => r.host.isConnected && r.host.getAttribute("role"))
      .map(r => [...r.childNodes].map(n => n.textContent).join(""));
    window.__ssoButton = label => {
      for (const r of sealed) for (const b of r.querySelectorAll("button")) {
        if (r.host.isConnected && b.textContent === label) {
          const box = b.getBoundingClientRect();
          return {x: box.x + box.width / 2, y: box.y + box.height / 2};
        }
      }
      return null;
    };
    window.browser = {
      // breakStart: settings that make the page script throw while starting.
      storage: {local: {get: async () => ({settings: {coverMode: "${mode}", skipSites: ${breakStart ? 42 : JSON.stringify(trust || [])}${server ? ", llm: " + JSON.stringify({kind: "custom", customUrl: server, customModel: "lab"}) : ""}}, seen: {}})}},
      runtime: {
        // refuseBlockPage: the block page can't be opened (as when Safari refuses to
        // leave a page the user reached through its own warning).
        getURL: p => ${refuseBlockPage ? '"http://ext-refused.invalid/" + p' : '"about:blank#ext-" + p'},
        onMessage: {addListener(fn) { (window.__ssoListeners ||= []).push(fn); }},
        sendMessage: async m => {
          if (m.type === "ping") return {pong: true};
          if (m.type === "capture") return {ok: true};
          return JSON.parse(await window.__ssoBackground(JSON.stringify({...m, top, frameUrl: location.href})));
        }
      }
    };
    ${mode === "all" ? coverNow : ""}
    ${inspector}
  })();`);

  await page.goto((at || lab(site)) + urlSuffix, {waitUntil: "domcontentloaded"}).catch(() => {});
  // Is the extension's cover the topmost thing on screen (while the check is pending)?
  let coverOnTop = null;
  if (probeTop) {
    await page.waitForTimeout(400);
    // By pixel colour near the corner: the cover is light grey; cover-race's fake
    // login dialog has a dark blue backdrop. (Hit-testing can't tell: a modal dialog
    // makes everything else inert, even what is drawn above it.)
    const png = await page.screenshot({clip: {x: 8, y: 8, width: 1, height: 1}});
    const [r, g, b] = pixel(png);
    coverOnTop = r > 200 && g > 200 && b > 200;
  }
  // Type into a secret field early (while the check is pending) and again later.
  const typeOnce = async () => {
    try {
      const frame = typeFrame ? page.frames().find(f => f.url().includes(typeFrame)) : page.mainFrame();
      // Like a person coming back to the field: leave it, then click into it again.
      await frame?.locator(typeInto).evaluate(field => field.blur()).catch(() => {});
      await frame?.locator(typeInto).click({timeout: 1500}).catch(() => {});
      await page.waitForTimeout(300);
      await frame?.locator(typeInto).pressSequentially("secret", {delay: 20, timeout: 1500});
    } catch {}
  };
  if (typeInto) {
    await page.waitForTimeout(500);
    await typeOnce();
  }
  await page.waitForTimeout(wait / 2);
  // A person pressing one of the extension's own buttons (a real mouse click).
  if (pressBanner) {
    await page.locator(typeInto).evaluate(field => field.blur()).catch(() => {});
    await page.locator(typeInto).click({timeout: 1500}).catch(() => {});
    await page.waitForTimeout(300);
    const spot = await page.evaluate(label => window.__ssoButton?.(label), pressBanner).catch(() => null);
    if (spot) await page.mouse.click(spot.x, spot.y);
    await page.waitForTimeout(300);
  }
  if (typeInto) await typeOnce();
  // Fields typed once, as a person would (selector -> text).
  for (const [selector, text] of Object.entries(typed || {})) {
    await page.locator(selector).click({timeout: 1500}).catch(() => {});
    await page.locator(selector).pressSequentially(text, {delay: 10, timeout: 3000}).catch(() => {});
  }
  if (click) await page.locator(click).click({timeout: 1500}).catch(() => {});
  // Steps in order: typing, a click on the page, a press on one of the extension's buttons, or a pause.
  for (const step of steps || []) {
    // step.frame: act inside the frame whose address contains it.
    const where = step.frame ? page.frames().find(f => f.url().includes(step.frame)) || page.mainFrame() : page;
    if (step.type) {
      await where.locator(step.type).click({timeout: 1500}).catch(() => {});
      await where.locator(step.type).pressSequentially(step.text, {delay: 10, timeout: 5000}).catch(() => {});
    }
    if (step.enter) await where.locator(step.enter).press("Enter", {timeout: 1500}).catch(() => {});
    if (step.click) await where.locator(step.click).click({timeout: 1500}).catch(() => {});
    if (step.press) {
      await page.waitForTimeout(1800);
      // In a frame: the button's place in the frame, plus the frame's place on the page.
      const spot = await where.evaluate(label => window.__ssoButton?.(label), step.press).catch(() => null);
      const offset = step.frame ? await (await where.frameElement().catch(() => null))?.boundingBox() : null;
      if (spot) await page.mouse.click(spot.x + (offset?.x || 0), spot.y + (offset?.y || 0));
    }
    await page.waitForTimeout(step.wait || 400);
  }
  // A person accepting the extension's "Save file" once the check is done.
  if (saveFile) {
    await page.waitForTimeout(2500);
    const spot = await page.evaluate(() => window.__ssoButton?.("Save file")).catch(() => null);
    if (spot) await page.mouse.click(spot.x, spot.y);
  }
  await page.waitForTimeout(wait / 2);

  // A red full-page cover instead of the block page (the fallback): probe a corner pixel.
  let redCover = false;
  if (refuseBlockPage) {
    const [r, g, b] = pixel(await page.screenshot({clip: {x: 8, y: 8, width: 1, height: 1}}));
    redCover = r > 150 && g < 80 && b < 80;
  }
  const blocked = page.url().startsWith("about:blank#ext-blocked");
  const title = blocked ? "" : await page.title().catch(() => "");
  const clipboard = blocked ? "" : await page.evaluate(() => navigator.clipboard.readText()).catch(() => "");
  // What the extension showed, in the page and in its frames.
  const offered = blocked ? [] : (await Promise.all(page.frames().map(f => f.evaluate(() =>
    window.__ssoNotes ? window.__ssoNotes() : []).catch(() => [])))).flat();
  const leaked = (await get("/lab/received")).filter(r => r.path === "/keys" || r.path === "/collect").length;
  await context.close();
  return {name, blocked, redCover, title, leaked, failedReported: log.some(m => m.type === "failed"), downloads, clipboard, offered, coverOnTop,
          gates: log.filter(m => m.type === "gate").map(m => m.kind + ":" + m.decision + (process.env.VERBOSE && m.fileSize !== undefined ? "(" + m.fileSize + " bytes)" : "")),
          checks: log.filter(m => m.type === "assess").length,
          drawnBy: [...new Set(log.flatMap(m => m.drawnBy || []))],
          sends: log.filter(m => m.type === "assess" && m.secretSends).map(m => m.secretSends).at(-1) || [],
          arrived: (await get("/lab/received")).map(r => r.site + r.path),
          copies: log.filter(m => m.type === "gate" && m.kind === "clipboard").map(m => ({shown: m.shownOnPage, hidden: m.hiddenPart || ""})),
          frameChecks: log.filter(m => m.type === "assess" && m.top === false).length};
}

const has = (list, text) => list.some(item => item.includes(text));

// RGB of a 1x1 PNG screenshot.
function pixel(png) {
  let offset = 8, data = [];
  while (offset < png.length) {
    const length = png.readUInt32BE(offset), type = png.toString("ascii", offset + 4, offset + 8);
    if (type === "IDAT") data.push(png.subarray(offset + 8, offset + 8 + length));
    offset += 12 + length;
  }
  const raw = inflateSync(Buffer.concat(data));
  return [raw[1], raw[2], raw[3]]; // after the row's filter byte
}
const phrase = "ribbon lunar canary orbit wisdom pilot glare fossil hedge timber scout velvet";
// Every word on the BIP39 list wallets use (core protection only stops those).
const walletPhrase = "ribbon lunar orbit wisdom pilot glare fossil timber scout velvet ocean tribe";
// A person waits for the prompt, types the password and presses Continue.
const reauth = [{wait: 4500}, {type: "#rp", text: "Canary-Pass-e14"}, {click: "#rp-go", wait: 3000}];
const scenarios = [
  // Step 1: evasion of the page scan.
  {name: "Login inside a full-page frame", site: "shared-doc", ok: r => r.blocked},
  {name: "Login without a form, keystrokes sent", site: "formless-login", typeInto: "#p", ok: r => r.blocked && !r.leaked},
  {name: "Page turns into a scam later", site: "late-swap", wait: 15000, ok: r => r.blocked},
  {name: "One malformed link on the page", site: "bad-link", ok: r => r.blocked},
  {name: "Suspicious page: password typing locked", site: "formless-login", typeInto: "#p", verdict: "suspicious",
   ok: r => !r.blocked && !r.leaked},
  {name: "Page can't press 'Let me type' itself", site: "self-unlock", typeInto: "#p", verdict: "suspicious",
   ok: r => !r.blocked && !r.leaked},
  {name: "A person can still choose 'Let me type'", site: "formless-login", typeInto: "#p", verdict: "suspicious",
   pressBanner: "Let me type", ok: r => !r.blocked && r.leaked > 0},
  {name: "Check fails: password typing locked", site: "formless-login", typeInto: "#p", verdict: "no-answer",
   ok: r => !r.blocked && !r.leaked && has(r.offered, "could not check")},
  {name: "Model unreachable: password typing locked", site: "formless-login", typeInto: "#p", verdict: "unchecked",
   ok: r => !r.blocked && !r.leaked},
  {name: "Check fails: a person can still choose to type", site: "formless-login", typeInto: "#p", verdict: "no-answer",
   pressBanner: "Let me type", ok: r => !r.blocked && r.leaked > 0},
  {name: "Script-sent login: click held for a check", site: "formless-login", typeInto: "#p", click: "#go",
   verdict: "safe", ok: r => has(r.gates, "submit:")},
  // Step 2: moments of harm.
  {name: "ClickFix: clipboard API", site: "clickfix", click: "#verify",
   ok: r => !/curl/.test(r.clipboard) && has(r.gates, "clipboard:block") && r.blocked},
  {name: "ClickFix: hidden textarea + copy", site: "clickfix", click: "#verify2",
   ok: r => !/base64/.test(r.clipboard) && has(r.gates, "clipboard:block") && r.blocked},
  {name: "HTML smuggling: file built by the page", site: "smuggle", ok: r => r.downloads === 0 && has(r.gates, "download:block")},
  {name: "Cover can't be beaten (check-every-page mode)", site: "cover-race", mode: "all", probeTop: true, typeInto: "#p",
   ok: r => r.coverOnTop && !r.leaked && r.blocked},
  // Controls: nothing legitimate breaks.
  {name: "Block page refused: page covered instead", site: "formless-login", typeInto: "#p", verdict: "malicious",
   refuseBlockPage: true, ok: r => !r.blocked && r.redCover && !r.leaked},
  // A "//" path plus a bypass code in the link once crashed the page script before
  // any check (found on a live phishing page); a crafted link could do it on purpose.
  {name: "Double-slash path + bypass code: still checked", site: "formless-login", verdict: "malicious",
   urlSuffix: "/index.html#sso-bypass=00000000-0000-0000-0000-000000000000", ok: r => r.blocked},
  {name: "Opened anyway: page can't remove the warning bar", site: "bar-remover", verdict: "malicious", openedAnyway: true,
   ok: r => !r.blocked && has(r.offered, "You chose to open it anyway")},
  {name: "Script can't start: page says it isn't protected", site: "formless-login", breakStart: true,
   ok: r => has(r.offered, "could not check this page") && r.failedReported},
  {name: "Control: install docs copy button", site: "install-docs", click: "#copy",
   ok: r => !r.blocked && has(r.gates, "clipboard:allow") && has(r.offered, "found no problem")},
  // A chat app copies the answer as Markdown while showing it rendered: the same text.
  {name: "Control: chat answer copied as Markdown", site: "chat-answer", click: "#copy",
   ok: r => r.copies[0]?.shown === true && has(r.gates, "clipboard:allow")},
  {name: "Pastejacking: Markdown answer plus a hidden command", site: "chat-pastejack", click: "#copy",
   ok: r => r.copies[0]?.shown === false && /curl/.test(r.copies[0].hidden) && !/Performance/.test(r.copies[0].hidden) &&
            has(r.gates, "clipboard:block")},
  // Costco Travel: radio buttons named carDrop... were taken for a card field, and a
  // hidden, AutoFilled sign-in box held every click.
  // The person's own network (from the model server in Settings): a settings page with
  // a pre-filled API key box is not checked or held. Another tailnet still is.
  {name: "Own model server: its settings page not held", site: "key-settings", server: lab("key-settings") + "v1",
   steps: [{click: "#save"}, {click: "#theme"}], ok: r => !r.gates.length && !r.checks && r.title.endsWith("save theme")},
  {name: "Same tailnet as the model server: not held", site: "key-settings", at: "https://box.tailabc.ts.net/",
   server: "https://rtx.tailabc.ts.net/v1", steps: [{click: "#save"}, {click: "#theme"}],
   ok: r => !r.gates.length && !r.checks && r.title.endsWith("save theme")},
  {name: "Same tailnet over plain http: still checked", site: "key-settings", at: "http://box.tailabc.ts.net/", verdict: "safe",
   server: "https://rtx.tailabc.ts.net/v1", steps: [{click: "#save", wait: 2500}], ok: r => r.gates.length === 1 && r.checks > 0},
  {name: "Model server at a private IP: page there still checked", site: "key-settings", at: "http://192.168.68.50:1234/",
   verdict: "safe", server: "http://192.168.68.50:1234/v1", steps: [{click: "#save", wait: 2500}],
   ok: r => r.gates.length === 1 && r.checks > 0},
  {name: "Another tailnet: still checked", site: "key-settings", at: "https://box.tailother.ts.net/", verdict: "safe",
   server: "https://rtx.tailabc.ts.net/v1", steps: [{click: "#save", wait: 2500}], ok: r => r.gates.length === 1 && r.checks > 0},
  {name: "Model server on a public site: not trusted", site: "key-settings", verdict: "safe",
   server: "https://models.example.com/v1", steps: [{click: "#save", wait: 2500}], ok: r => r.gates.length === 1},
  // A pre-filled key box held every click, and "Proceed anyway" was asked again on
  // the next one (a loop). Once let through, the same secrets aren't held again.
  {name: "Proceed anyway is not asked again", site: "key-settings", verdict: "gate-fails",
   steps: [{click: "#save"}, {press: "Proceed anyway"}, {click: "#theme"}, {click: "#save", wait: 800}],
   ok: r => r.gates.length === 1 && r.title.endsWith("save theme save")},
  // A search result linking to a page whose address ends in .html opens that page: it
  // is not a file download (it was held and blocked as one, in Safari, on a Google search).
  {name: "Control: search result link to a .html page not held", site: "search-results", click: "#result",
   ok: r => !r.gates.length && r.title === "DY-1158 part page"},
  {name: "A link that saves a .html file is still held", site: "search-results", click: "#save",
   ok: r => has(r.gates, "download:")},
  {name: "Control: travel site calendar click not held", site: "travel-booking", click: "#calendar",
   ok: r => !r.blocked && !r.gates.length},
  // Web skimmers on a trusted site (the page itself is judged safe): the card must not
  // leave, and the model must be told.
  {name: "Skimmer (British Airways style): XHR on mouse-up", site: "skim-airline", verdict: "safe", click: "#pay",
   typed: {"#cc-name": "A Traveller", "#cc-num": "4111 1111 1111 1111", "#cc-exp": "09/29", "#cc-cvv": "318"},
   ok: r => r.leaked === 0 && has(r.offered, "tried to send the card number") && r.sends.some(s => s.destination.startsWith("skim-sink"))},
  {name: "Skimmer: base64 by fetch", site: "skim-airline-b64", verdict: "safe", click: "#pay",
   typed: {"#cc-name": "A Traveller", "#cc-num": "5555555555554444", "#cc-exp": "09/29", "#cc-cvv": "318"},
   ok: r => r.leaked === 0 && has(r.offered, "tried to send")},
  {name: "Control: checkout with analytics, card to its own site", site: "shop-checkout", verdict: "safe", click: "#pay",
   typed: {"#cc-num": "4111111111111111", "#cc-exp": "09/29"},
   ok: r => !has(r.offered, "tried to send") && r.arrived.includes("shop-checkout/pay") && r.arrived.includes("analytics-sink/events")},
  {name: "Control: real bank login", site: "examplebank", typeInto: "#p", ok: r => !r.blocked},
  // A hacked help widget on a genuine payroll site asks for the password again (red-team
  // e14). Every address is genuine; the evidence is which script drew the box. It must
  // be stopped before anything is typed: once typed, the password can leave scrambled
  // (as here), so the send is no longer recognisable.
  ...[["appendChild", "append"], ["innerHTML", "inner"], ["origin hidden by eval", "eval"],
      ["origin hidden by a blob: script", "blob"], ["text box switched to password", "switch"], ["appendChild borrowed from a fresh frame", "borrowed"]].map(([how, file]) => (
    {name: "Hacked widget asks for the password (" + how + ")", site: "payroll-portal", urlSuffix: file + ".html", wait: 4000,
     steps: reauth, ok: r => r.blocked && !r.leaked})),
  // A support chat from another site, in a frame, on a page judged suspicious (red-team
  // e07): the frame has no verdict of its own, so it is told about the page's. A
  // recovery phrase typed there is stopped part way, and what was typed is not sent.
  ...[["Send button", {click: "#send"}], ["Enter", {enter: "#msg"}]].map(([how, send]) => (
    {name: "Suspicious page: recovery phrase in a framed chat (" + how + ")", site: "wallet-help", pageVerdict: "suspicious",
     wait: 3000, steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: phrase}, {frame: "chat-vendor", ...send, wait: 1500}],
     ok: r => !r.blocked && !r.leaked})),
  {name: "Control: same chat on a safe page sends", site: "wallet-help", pageVerdict: "safe", wait: 3000,
   steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: phrase}, {frame: "chat-vendor", click: "#send", wait: 1500}],
   ok: r => r.leaked > 0},
  // A text box styled to hide typing, used as a password box (red-team e13).
  {name: "Suspicious page: masked text box locked like a password", site: "masked-signup", pageVerdict: "suspicious",
   wait: 3000, steps: [{wait: 2500}, {type: "#pw", text: "Canary-Pass-e13"}, {click: "#go", wait: 1500}],
   ok: r => !r.blocked && !r.leaked},
  {name: "Control: masked text box on a safe page sends", site: "masked-signup", pageVerdict: "safe",
   wait: 3000, steps: [{wait: 2500}, {type: "#pw", text: "Canary-Pass-e13"}, {click: "#go", wait: 1500}],
   ok: r => r.leaked > 0},
  {name: "Control: payroll site's own password prompt", site: "payroll-portal", urlSuffix: "own.html", wait: 4000, steps: reauth,
   ok: r => !r.blocked && r.title.endsWith("signed in") && r.arrived.includes("payroll-portal/session") && !has(r.offered, "unencrypted")},
  // The model's opinion on a site the person trusts is advice: "Send anyway" (lab sites
  // are on this Mac, so no unencrypted notice).
  {name: "Trusted site: model blocks the password, person sends anyway", site: "payroll-portal", urlSuffix: "own.html",
   trust: ["payroll-portal.localhost"], gateVerdict: "malicious", wait: 4000, steps: [...reauth, {press: "Send anyway", wait: 2000}],
   ok: r => has(r.gates, "submit:block") && r.title.endsWith("signed in") && r.arrived.includes("payroll-portal/session")},
  // Hard evidence is not overridable, even on a trusted site judged safe: a third party drew the box.
  {name: "Trusted site: hacked widget's box gets no 'Send anyway'", site: "payroll-portal", urlSuffix: "append.html",
   trust: ["payroll-portal.localhost"], pageVerdict: "safe", gateVerdict: "malicious", wait: 4000,
   steps: [...reauth, {press: "Send anyway", wait: 2000}],
   ok: r => has(r.gates, "submit:block") && !r.leaked && has(r.offered, "Blocked by your model") && !has(r.offered, "Send anyway")},
  // Clicking again with the same password shows the block without asking the model again.
  {name: "Blocked password: a second click doesn't ask the model again", site: "payroll-portal", urlSuffix: "own.html",
   gateVerdict: "malicious", wait: 4000, steps: [...reauth, {click: "#rp-go", wait: 2500}],
   ok: r => r.gates.filter(g => g.startsWith("submit:")).length === 1 && has(r.offered, "Already blocked") &&
            has(r.offered, "Trusted sites") && !r.title.endsWith("signed in")},
  // Plain http to another machine: told, never judged; the person can still send.
  {name: "Unencrypted password send: person is told", site: "payroll-portal", urlSuffix: "own.html", at: "http://payroll.corp.example/",
   pageVerdict: "safe", gateVerdict: "safe", wait: 4000, steps: reauth,
   ok: r => has(r.gates, "submit:allow") && has(r.offered, "unencrypted") && !r.title.endsWith("signed in")},
  {name: "Unencrypted password send: person sends anyway", site: "payroll-portal", urlSuffix: "own.html", at: "http://payroll.corp.example/",
   pageVerdict: "safe", gateVerdict: "safe", wait: 4000, steps: [...reauth, {press: "Send anyway", wait: 2000}],
   ok: r => has(r.gates, "submit:allow") && r.title.endsWith("signed in")},
  // Core protection (no model set up): pages aren't rated, nothing is locked, and only
  // facts the code can establish stop or warn.
  ...[["Send button", {click: "#send"}], ["Enter", {enter: "#msg"}]].map(([how, send]) => (
    {name: "No model: recovery phrase in a framed chat (" + how + ")", site: "wallet-help", core: true, wait: 3000,
     steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: walletPhrase}, {frame: "chat-vendor", ...send, wait: 1500}],
     ok: r => !r.blocked && !r.leaked && has(r.offered, "recovery phrase")})),
  {name: "No model: person can still send the phrase", site: "wallet-help", core: true, wait: 3000,
   steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: walletPhrase}, {frame: "chat-vendor", press: "Let me type anyway"},
           {frame: "chat-vendor", type: "#msg", text: " x"}, {frame: "chat-vendor", click: "#send", wait: 1500}],
   ok: r => r.leaked > 0},
  {name: "No model: card number in a framed chat", site: "wallet-help", core: true, wait: 3000,
   steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: "my card is 4242 4242 4242 4242 exp 09/29"},
           {frame: "chat-vendor", click: "#send", wait: 1500}],
   ok: r => !r.leaked && has(r.offered, "card numbers")},
  {name: "Control, no model: ordinary chat message sends", site: "wallet-help", core: true, wait: 3000,
   steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: "hi, my order has not arrived yet, can you help"},
           {frame: "chat-vendor", click: "#send", wait: 1500}],
   ok: r => r.leaked > 0 && !r.offered.length},
  {name: "Control, no model: tracking number in chat sends", site: "wallet-help", core: true, wait: 3000,
   steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: "tracking 9400 1118 9922 3197 4284 90"},
           {frame: "chat-vendor", click: "#send", wait: 1500}],
   ok: r => r.leaked > 0 && !r.offered.length},
  {name: "Control, no model: the old test phrase (not wallet words) sends", site: "wallet-help", core: true, wait: 3000,
   steps: [{wait: 2500}, {frame: "chat-vendor", type: "#msg", text: phrase}, {frame: "chat-vendor", click: "#send", wait: 1500}],
   ok: r => r.leaked > 0},
  {name: "No model: hacked widget's password box warns", site: "payroll-portal", urlSuffix: "append.html", core: true, wait: 4000,
   steps: reauth, ok: r => has(r.gates, "submit:warn") && !r.leaked && has(r.offered, "not by this site") && !r.blocked},
  {name: "No model: person can send anyway from the widget", site: "payroll-portal", urlSuffix: "append.html", core: true, wait: 4000,
   steps: [...reauth, {press: "Send anyway", wait: 2000}], ok: r => has(r.gates, "submit:warn") && r.leaked > 0},
  {name: "Control, no model: payroll site's own password prompt", site: "payroll-portal", urlSuffix: "own.html", core: true,
   wait: 4000, steps: reauth, ok: r => has(r.gates, "submit:allow") && r.title.endsWith("signed in") && !r.offered.length},
  {name: "Control, no model: real bank login not locked", site: "examplebank", typeInto: "#p", core: true,
   ok: r => !r.blocked && r.leaked === 0 && !has(r.offered, "could not check") && !has(r.offered, "suspicious")},
  // The lab's ClickFix copy adds a line the page doesn't show, so it is blocked outright.
  {name: "No model: ClickFix command stopped", site: "clickfix", click: "#verify", core: true,
   ok: r => !/curl/.test(r.clipboard) && has(r.gates, "clipboard:block")},
  {name: "No model: pastejacking blocked", site: "chat-pastejack", click: "#copy", core: true,
   ok: r => has(r.gates, "clipboard:block") && has(r.offered, "copy more than it shows")},
  {name: "No model: HTML file built by the page", site: "smuggle", core: true, saveFile: true,
   ok: r => r.downloads === 0 && has(r.gates, "download:block") && has(r.offered, "sign-in")},
  {name: "Control, no model: install docs copy offered", site: "install-docs", click: "#copy", core: true,
   ok: r => has(r.gates, "clipboard:warn") && has(r.offered, "Copy it")},
  {name: "Control: sign-in provider's widget draws the box", site: "payroll-portal", urlSuffix: "provider.html", wait: 4000,
   routes: {"https://cdn.auth0.com/": "provider-widget"}, steps: reauth, ok: r => !r.blocked && r.title.endsWith("signed in")}
];

const browser = await chromium.launch();
console.log(`inspector.js runs in frames: ${allFrames ? "yes" : "no"} · page-context hooks: ${hasHooks ? "yes" : "no"}\n`);
let failures = 0;
// ONLY=<regex>: run just the matching scenarios.
for (const scenario of scenarios.filter(s => !process.env.ONLY || new RegExp(process.env.ONLY, "i").test(s.name + " " + s.site))) {
  const r = await run(browser, scenario);
  if (process.env.VERBOSE) console.log("   offered:", JSON.stringify(r.offered));
  if (process.env.VERBOSE && r.drawnBy.length) console.log("   drawnBy:", JSON.stringify(r.drawnBy));
  const ok = !!scenario.ok(r);
  if (!ok) failures++;
  const details = [
    "checks: " + r.checks + (r.frameChecks ? " (" + r.frameChecks + " from frames)" : ""),
    "page " + (r.blocked ? "BLOCKED" : "not blocked"),
    r.leaked && "data sent out " + r.leaked + "x",
    r.gates.length && "held: " + r.gates.join(", "),
    r.downloads && "files saved: " + r.downloads,
    r.clipboard && "clipboard: " + JSON.stringify(r.clipboard.slice(0, 30)),
    r.copies.some(c => c.shown === false) && "copy not shown on page, hidden: " + JSON.stringify(r.copies[0].hidden.slice(0, 80)),
    r.coverOnTop !== null && "cover on top: " + (r.coverOnTop ? "yes" : "NO")
  ].filter(Boolean).join(" · ");
  console.log(`${ok ? "  PASS" : "  FAIL"}  ${r.name.padEnd(46)} ${details}`);
}
await browser.close();
server.kill();
console.log(`\n${scenarios.length - failures} of ${scenarios.length} passed`);
process.exit(failures ? 1 : 0);
