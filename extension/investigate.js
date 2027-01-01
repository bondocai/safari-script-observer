// Investigation of pages the model is unsure about. Code, not the model, decides
// what is looked up, so a malicious page cannot steer the extension into
// fetching addresses of its choosing. The checks run in parallel; the model then
// reads the facts and makes the final call.
//
// What leaves this Mac:
//   - the registrable domain name, to the public registration records of its
//     registry (found via IANA's published registry list), and,
//     for young domains, to public certificate logs (crt.sh);
//   - plain GET requests (no cookies, no scripts run) to the site's home page and
//     to the home page of any other site its forms send data to;
//   - a periodic download of the OpenPhish public phishing list, which is then
//     checked locally (no browsing data is sent for it).

// Facts about the page's domain, computed here (with the Public Suffix List in
// psl.js) rather than in the page script. A user site on shared hosting
// ("phish.pages.dev") is its own domain, not the platform's.
function domainFacts(host) {
  const domain = registrableDomain(host);
  const platform = sharedHostingPlatform(host);
  const name = platform ? host.slice(0, -(platform.length + 1)).split(".").pop() : domain.split(".")[0];
  return {
    host, registrableDomain: domain, punycode: /(^|\.)xn--/.test(host),
    ...(platform ? {sharedHostingPlatform: platform} : {}),
    digitsMixedIntoWord: /[a-z][0-9][a-z]|[a-z][0-9]$|^[0-9][a-z]/i.test(name),
    securityWordsInDomain: (host.match(/login|signin|secure|verify|account|update|support|wallet|auth/gi) || []).map(w => w.toLowerCase()),
    hyphens: (name.match(/-/g) || []).length
  };
}

// Services that phishing kits commonly use to receive stolen form data.
const exfilPatterns = {
  "Telegram bot API": /api\.telegram\.org\/bot/i,
  "Discord webhook": /discord(?:app)?\.com\/api\/webhooks/i,
  "FormSubmit": /formsubmit\.co/i,
  "Getform": /getform\.io/i,
  "EmailJS": /api\.emailjs\.com/i,
  "webhook.site": /webhook\.site/i,
  "ngrok tunnel": /\.ngrok(?:-free)?\.(?:io|app|dev)/i,
  "Pipedream": /\.m\.pipedream\.net/i
};

function exfilIndicators(text) {
  return Object.keys(exfilPatterns).filter(name => exfilPatterns[name].test(text || ""));
}

// A browser-like identity, so sites that show different content to obvious
// scanners are less likely to hide what a visitor sees.
const browserHeaders = {
  "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
  "Accept": "text/html,application/xhtml+xml"
};

async function nativeGet(url, timeoutMs, headers = {}) {
  // publicOnly: the Mac app refuses private and local addresses, including
  // names that resolve to them and redirects to them.
  const reply = await native({type: "http", method: "GET", url, headers, timeoutMs, publicOnly: true});
  if (reply?.error) throw new Error(reply.error);
  return reply;
}

// Lookups are cached so repeat investigations of a site are instant.
const lookupCache = new Map();
async function cachedLookup(key, ttlMs, fn) {
  const hit = lookupCache.get(key);
  if (hit && Date.now() - hit.at < ttlMs) return hit.value;
  const value = await fn();
  lookupCache.set(key, {value, at: Date.now()});
  return value;
}

const daysSince = iso => Math.max(0, Math.floor((Date.now() - Date.parse(iso)) / 86400000));

// IANA's list of which registry answers registration queries (RDAP) for each
// domain ending; downloaded at most weekly.
let rdapRegistries = null;
// Registries that answer RDAP with registration dates but are missing from IANA's
// list (checked 2026-11-27). IANA's own entry wins if one appears.
const rdapMissingFromIana = {us: "https://rdap.nic.us/", io: "https://rdap.identitydigital.services/rdap/",
  me: "https://rdap.identitydigital.services/rdap/", co: "https://rdap.registry.co/co/"};
async function rdapBaseFor(domain) {
  if (!rdapRegistries || Date.now() - rdapRegistries.at > 7 * 86400e3) {
    const stored = (await browser.storage.local.get("rdapRegistries")).rdapRegistries;
    if (stored && Date.now() - stored.at < 7 * 86400e3) {
      rdapRegistries = stored;
    } else {
      const reply = await nativeGet("https://data.iana.org/rdap/dns.json", 8000);
      if (reply.status !== 200) throw new Error("IANA registry list returned " + reply.status);
      const map = {};
      for (const [endings, urls] of JSON.parse(reply.body).services) {
        for (const ending of endings) map[ending.toLowerCase()] = urls.find(u => u.startsWith("https:")) || urls[0];
      }
      rdapRegistries = {at: Date.now(), map};
      await browser.storage.local.set({rdapRegistries});
    }
  }
  const labels = domain.split(".");
  for (let i = 1; i < labels.length; i++) {
    const ending = labels.slice(i).join(".");
    const base = rdapRegistries.map[ending] || rdapMissingFromIana[ending];
    if (base) return base.endsWith("/") ? base : base + "/";
  }
  return null;
}

async function domainAgeDays(domain) {
  return cachedLookup("rdap:" + domain, 24 * 3600e3, async () => {
    const base = await rdapBaseFor(domain);
    if (!base) return null; // this domain ending publishes no registration records
    const reply = await nativeGet(base + "domain/" + encodeURIComponent(domain), 6000,
                                  {Accept: "application/rdap+json"});
    if (reply.status !== 200) return null;
    const registered = (JSON.parse(reply.body).events || []).find(e => e.eventAction === "registration");
    return registered ? daysSince(registered.eventDate) : null;
  });
}

// Only used for young or unknown-age domains: old, busy domains have enormous
// certificate histories, and their age is already known.
async function certificateAgeDays(domain) {
  return cachedLookup("crt:" + domain, 24 * 3600e3, async () => {
    const reply = await nativeGet("https://crt.sh/?q=" + encodeURIComponent(domain) + "&output=json", 8000);
    if (reply.status !== 200) return null;
    const entries = JSON.parse(reply.body);
    if (!Array.isArray(entries) || !entries.length) return null;
    const earliest = entries.reduce((min, e) => (e.not_before < min ? e.not_before : min), entries[0].not_before);
    return daysSince(earliest + "Z");
  });
}

// Facts about a page fetched as raw HTML: nothing on it runs.
async function pageSummary(url) {
  return cachedLookup("page:" + url, 3600e3, async () => {
    const reply = await nativeGet(url, 6000, browserHeaders);
    const doc = new DOMParser().parseFromString(reply.body || "", "text/html");
    const finalUrl = new URL(reply.finalUrl || url);
    const links = [...doc.querySelectorAll("a[href]")].map(a => {
      try { return new URL(a.getAttribute("href"), finalUrl); } catch { return null; }
    }).filter(Boolean);
    const text = (doc.body?.textContent || "").replace(/\s+/g, " ").trim();
    const inline = [...doc.querySelectorAll("script")].filter(s => !s.getAttribute("src")).map(s => s.textContent).join("\n");
    return {
      status: reply.status,
      redirectedTo: finalUrl.origin !== new URL(url).origin ? finalUrl.origin : null,
      title: (doc.title || "").trim().slice(0, 100),
      textExcerpt: text.slice(0, 300),
      textLength: text.length,
      internalLinks: new Set(links.filter(l => l.origin === finalUrl.origin).map(l => l.pathname)).size,
      externalLinkSites: new Set(links.filter(l => l.origin !== finalUrl.origin).map(l => l.hostname)).size,
      passwordForms: doc.querySelectorAll('input[type="password"]').length,
      looksLikeDefaultOrParkedPage: /index of \/|welcome to nginx|apache2? (ubuntu )?default page|it works!|domain (is )?for sale|parked|coming soon|cpanel/i
        .test(doc.title + " " + text.slice(0, 500)),
      dataTheftServicesInScripts: exfilIndicators(inline)
    };
  });
}

// OpenPhish community feed: downloaded at most every 6 hours, checked locally.
let openPhishFeed = null;
async function openPhishList() {
  if (openPhishFeed && Date.now() - openPhishFeed.at < 6 * 3600e3) return openPhishFeed;
  const stored = (await browser.storage.local.get("openPhish")).openPhish;
  if (stored && Date.now() - stored.at < 6 * 3600e3) {
    openPhishFeed = {at: stored.at, urls: new Set(stored.urls), hosts: new Set(stored.hosts)};
    return openPhishFeed;
  }
  const reply = await nativeGet("https://openphish.com/feed.txt", 10000);
  if (reply.status !== 200) throw new Error("OpenPhish feed returned " + reply.status);
  const urls = reply.body.split("\n").map(line => line.trim()).filter(line => /^https?:\/\//.test(line));
  const hosts = urls.map(u => { try { return new URL(u).hostname; } catch { return ""; } }).filter(Boolean);
  openPhishFeed = {at: Date.now(), urls: new Set(urls.map(u => u.replace(/\/$/, ""))), hosts: new Set(hosts)};
  await browser.storage.local.set({openPhish: {at: openPhishFeed.at, urls: [...openPhishFeed.urls], hosts: [...openPhishFeed.hosts]}});
  return openPhishFeed;
}

async function openPhishMatch(pageUrl) {
  const feed = await openPhishList();
  const url = new URL(pageUrl);
  if (feed.urls.has((url.origin + url.pathname).replace(/\/$/, ""))) return "this exact page";
  if (feed.hosts.has(url.hostname)) return "this site (other pages reported)";
  return "not listed";
}

const settle = promise => promise.then(value => value, error => ({lookupFailed: error.message?.slice(0, 80) || "failed"}));

// Runs every check in parallel, bounded to ~12 seconds overall.
async function investigate(signals, pageUrl, scriptUrls) {
  const host = new URL(signals.page.origin).hostname;
  const local = isPrivateHost(host);
  const domain = registrableDomain(host);
  // On shared hosting the registry only knows the platform (pages.dev is years
  // old); that says nothing about a site anyone could have created today.
  const platform = sharedHostingPlatform(host);
  const notApplicable = platform && "not applicable: a user site on " + platform +
    ", where anyone can create a site; the platform's age says nothing about this site";
  const formSites = [...new Set((signals.forms || []).filter(f => f.crossOrigin && /^https?:/.test(f.actionOrigin))
    .map(f => f.actionOrigin))].filter(origin => !isPrivateHost(new URL(origin).hostname)).slice(0, 2);

  const ageLookup = local ? Promise.resolve("local test site")
    : platform ? Promise.resolve(notApplicable) : settle(domainAgeDays(domain));
  const work = {
    domain: Promise.resolve(domain),
    ...(platform ? {sharedHostingPlatform: Promise.resolve(platform)} : {}),
    domainAgeDays: ageLookup,
    certificateAgeDays: local ? Promise.resolve("local test site") : platform ? Promise.resolve(notApplicable) : ageLookup.then(age =>
      typeof age === "number" && age > 365 ? "not needed (domain is old)" : settle(certificateAgeDays(domain))),
    homePage: settle(pageSummary(signals.page.origin + "/")),
    formDestinations: Promise.all(formSites.map(async origin => ({
      site: origin,
      domainAgeDays: sharedHostingPlatform(new URL(origin).hostname)
        ? "not applicable: a user site on " + sharedHostingPlatform(new URL(origin).hostname)
        : await settle(domainAgeDays(registrableDomain(new URL(origin).hostname))),
      homePage: await settle(pageSummary(origin + "/"))
    }))),
    dataTheftServicesInPageScripts: Promise.resolve([...new Set([
      ...(signals.scripts?.inline || []).flatMap(s => exfilIndicators(s.excerpt)),
      ...scriptUrls.flatMap(src => scriptHashes.get(src)?.indicators || [])
    ])]),
    openPhish: local ? Promise.resolve("local test site") : settle(openPhishMatch(pageUrl))
  };

  const deadline = new Promise(resolve => setTimeout(() => resolve("timed out"), 12000));
  const facts = {};
  await Promise.all(Object.entries(work).map(async ([key, promise]) => {
    facts[key] = await Promise.race([promise, deadline]);
  }));
  return facts;
}

// Short, readable lines for the popup.
function describeInvestigation(facts) {
  const age = value => typeof value === "number" ? value + " days" + (value >= 730 ? " (" + Math.floor(value / 365) + " years)" : "")
    : value?.lookupFailed ? "lookup failed" : String(value ?? "unknown");
  const lines = [facts.domainAgeDays === "local test site"
    ? "Domain " + facts.domain + ": local test site (no public records)"
    : facts.sharedHostingPlatform
    ? "Site on shared hosting (" + facts.sharedHostingPlatform + "): anyone can create one, so its age is unknown"
    : "Domain " + facts.domain + " registered " + age(facts.domainAgeDays) + " ago"];
  if (typeof facts.certificateAgeDays === "number") lines.push("First certificate issued " + age(facts.certificateAgeDays) + " ago");
  const home = facts.homePage;
  if (home && !home.lookupFailed && home !== "timed out") {
    lines.push("Home page: " + (home.looksLikeDefaultOrParkedPage ? "default/parked page" :
      home.internalLinks + " internal links, \"" + (home.title || "untitled") + "\"") +
      (home.redirectedTo ? ", redirects to " + home.redirectedTo : ""));
  }
  for (const dest of facts.formDestinations || []) {
    lines.push("Form sends data to " + dest.site + " (registered " + age(dest.domainAgeDays) + " ago)");
  }
  if (facts.dataTheftServicesInPageScripts?.length) {
    lines.push("Scripts contact: " + facts.dataTheftServicesInPageScripts.join(", "));
  }
  if (typeof facts.openPhish === "string" && facts.openPhish !== "local test site") lines.push("OpenPhish list: " + facts.openPhish);
  return lines;
}

// ---- Deciding with the investigation's results -----------------------------------

// Investigate when the model is unsure, or when a never-visited site asks for a
// password or payment details.
function shouldInvestigate(first, signals, context) {
  // A first look of "malicious" is investigated too: a one-word answer must not
  // block a long-established site on its own (it named no evidence).
  if (!settings.investigate) return false;
  return first.verdict === "malicious" || first.verdict === "suspicious" || (context.asksForSecrets && !(signals.identity?.previousVisits > 0));
}

// The investigation may raise a verdict freely. It may lower "suspicious" or
// "malicious" only on hard evidence: a domain over a year old, not on the OpenPhish
// list, with no data-theft services in its scripts.
function settleInvestigation(first, second, facts) {
  const lines = facts.failed ? ["Investigation failed: " + facts.failed] : describeInvestigation(facts);
  if (second.error) return {...first, investigation: lines};
  const rank = {safe: 0, suspicious: 1, malicious: 2};
  const hardEvidenceOfLegitimacy = typeof facts.domainAgeDays === "number" && facts.domainAgeDays > 365 &&
    !/^this/.test(facts.openPhish || "") && !(facts.dataTheftServicesInPageScripts || []).length;
  const lowered = rank[second.verdict] < rank[first.verdict];
  if (lowered && !hardEvidenceOfLegitimacy) {
    return {...first, investigation: lines, source: first.source + " \u00b7 investigated (verdict kept)"};
  }
  return {...second, investigation: lines, firstVerdict: first.verdict,
          source: second.source + " \u00b7 after investigation (first: " + first.verdict + ")"};
}

// ---- Facts decide; the model's opinion alone never blocks or interrupts ------------
// Blocks need hard evidence; an interruption at the moment of harm needs a
// checkable risk on a page that asks for secrets; the model's opinion alone only
// shows on the toolbar badge and in the popup. Any model, or none, then gives the
// same few, explainable interruptions.

// The page claims to be `brand`: is it on that brand's own site? Code checks the
// claim against the domain, its age and its home page.
function brandMismatch(brand, facts) {
  const token = String(brand || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  if (token.length < 3 || !facts?.domain) return null;
  const domain = String(facts.domain || "");
  const label = domain.split(".")[0].replace(/[^a-z0-9]/g, "");
  const age = facts.domainAgeDays;
  const old = typeof age === "number" && age > 365;
  const title = String(facts.homePage?.title || "").toLowerCase().replace(/[^a-z0-9]/g, "");
  if (!facts.sharedHostingPlatform) {
    if (label === token) return null;
    if (old && (label.includes(token) || (label.length >= 4 && token.startsWith(label)) || title.includes(token))) return null;
  }
  const where = facts.sharedHostingPlatform
    ? "a user site on " + facts.sharedHostingPlatform + ", where anyone can make a page"
    : domain + (typeof age === "number" ? " (registered " + age + " days ago)" : "");
  return "This page presents itself as " + brand + ", but it is on " + where + ", not " + brand + "'s own site.";
}

// Facts an expert checks first, needing no model and no network: a sign-in page
// whose title names a listed brand (brands.js) on a site that brand doesn't own,
// and a page that relays a device sign-in code (see inspector.js).
function expertFacts(signals) {
  const found = [];
  let host = "";
  try { host = new URL(signals.page?.origin).hostname; } catch {}
  const hasPassword = (signals.forms || []).some(f => f.hasPassword) ||
    (signals.secretFields || []).some(f => f.type === "password");
  const brand = hasPassword ? listedBrandIn(signals.page?.title) : null;
  if (brand && host && !brandOwns(brand, host)) {
    found.push({kind: "brand", text: "This sign-in page calls itself " + brand.brand + ", but it is on " + host +
      ", which is not one of " + brand.brand + "'s sites (" + brand.domains.slice(0, 3).join(", ") + ")."});
  }
  if (signals.deviceCodePrompt) {
    const provider = {microsoft: "Microsoft", github: "GitHub", google: "Google", aws: "AWS"}[deviceLoginProvider(signals.deviceCodePrompt)] || "a sign-in provider";
    found.push({kind: "deviceCode", text: "This page tells you to enter a code at " + signals.deviceCodePrompt +
      ". If the code came from this page, entering it signs whoever made this page in to your " + provider +
      " account. Only enter a code shown by a TV, console or app you are setting up yourself."});
  }
  return found;
}

// No model, or the model could not answer: the expert facts still apply.
function coreWithFacts(base, signals) {
  const found = expertFacts(signals);
  if (!found.length) return base;
  return {...base, verdict: "suspicious", factChecked: true, summary: found[0].text,
          reasons: found.slice(1).map(f => f.text), source: base.source + " \u00b7 confirmed by facts"};
}

function factDecision(result, signals, context) {
  // "facts": the site's facts alone, while the model is still checking (see assessPage).
  if (!["server", "memory", "facts"].includes(result.decidedBy) || result.factChecked) return result;
  const f = result.facts || {};
  const hard = [], risk = [];
  if (/^this/.test(f.openPhish || "")) hard.push("This " + (f.openPhish === "this exact page" ? "page" : "site") +
    " is on the OpenPhish list of reported phishing.");
  if (f.dataTheftServicesInPageScripts?.length) hard.push("Its scripts contact " +
    f.dataTheftServicesInPageScripts.join(", ") + ", services phishing kits use to receive stolen data.");
  if (signals.secretSends?.length) hard.push("Its scripts tried to send what you typed to another site.");
  // Established: over a year old on its own domain. When the registration lookup
  // failed, a certificate history over a year old stands in (it only ever spares
  // the site a model-only banner; it never clears a fact).
  const yearOld = n => typeof n === "number" && n > 365;
  const established = !f.sharedHostingPlatform && (yearOld(f.domainAgeDays) ||
    (typeof f.domainAgeDays !== "number" && yearOld(f.certificateAgeDays)));
  const looked = typeof f.domain === "string";
  if (context.asksForSecrets) {
    if (typeof f.domainAgeDays === "number" && f.domainAgeDays < 30) {
      risk.push("This site was registered " + f.domainAgeDays + " days ago and asks for your password or payment details.");
    }
    for (const d of f.formDestinations || []) {
      if (typeof d.domainAgeDays === "number" && d.domainAgeDays < 30) {
        risk.push("Its form sends what you type to " + new URL(d.site).hostname + ", registered " + d.domainAgeDays + " days ago.");
      }
    }
    // An established site (over a year old, its own domain) is never interrupted on
    // a judgment call; a brand claim there is often a contracted vendor's portal.
    const mismatch = established ? null : brandMismatch(result.brand, f);
    if (mismatch) risk.push(mismatch);
  }
  const expert = expertFacts(signals);
  for (const fact of expert) {
    // Two facts agree: a brand's sign-in page on a site registered weeks ago.
    if (fact.kind === "brand" && typeof f.domainAgeDays === "number" && f.domainAgeDays < 30) {
      hard.push(fact.text + " The site was registered " + f.domainAgeDays + " days ago.");
    } else risk.push(fact.text);
  }
  // Middle setting: on a new or unknown-age site, the model's concern alone may
  // warn (banner; secret fields wait for the user) but never block.
  let modelOnly = false;
  // Never looked (closer look off): no facts, so the opinion stays on the badge.
  if (looked && !hard.length && !risk.length && !established && (result.verdict === "malicious" || result.verdict === "suspicious")) {
    risk.push((typeof f.domainAgeDays === "number" && !f.sharedHostingPlatform
      ? "Your model has concerns about this page, and this site is under a year old (registered " + f.domainAgeDays + " days ago)."
      : "Your model has concerns about this page, and this site's age can't be confirmed.") +
      (result.summary ? " " + result.summary : ""));
    modelOnly = true;
  }
  const opinion = result.verdict;
  const verdict = hard.length ? "malicious" : risk.length ? "suspicious" : "safe";
  const evidence = [...hard, ...risk];
  const {facts, ...rest} = result;
  return {...rest, verdict, factChecked: true,
    ...(opinion !== verdict ? {opinion} : {}),
    ...(evidence.length ? {summary: evidence[0], reasons: evidence.slice(1, 3)} : {}),
    source: result.source + (modelOnly ? " \u00b7 warned: your model's concern, on a site under a year old or of unknown age"
      : evidence.length ? " \u00b7 confirmed by facts"
      : opinion !== "safe" ? " \u00b7 not enforced: nothing confirms your model's concern" : "")};
}

// A held action: hard evidence (core protection's checks) blocks; the model's
// "block" interrupts only at a download or a copied command, or on a page whose
// facts are already suspicious; otherwise it is noted, not enforced.
function factGate(result, request, pageVerdict) {
  const core = coreGate(request);
  if (core.decision === "block") return {...core, opinion: result.decision};
  if (result.decision !== "block") return result;
  if (core.decision === "warn") return {...core, opinion: "block"};
  const kind = request.action.kind;
  const wary = pageVerdict?.verdict === "suspicious" || pageVerdict?.verdict === "malicious";
  const summary = kind === "download"
    ? "Your model has concerns about this file (open the extension for its reasons). Only save it if you expected it from this site."
    : kind === "clipboard"
    ? "Your model has concerns about this command (open the extension for its reasons). Only use it if you came here to install something yourself."
    : (pageVerdict?.summary || "This page looks suspicious.") + " Only send this if you are sure this is the real site.";
  if (wary || kind === "download" || kind === "clipboard") return {...result, decision: "warn", opinion: "block", summary};
  return {...result, decision: "allow", opinion: "block",
          source: result.source + " \u00b7 not enforced: nothing confirms your model's concern"};
}
