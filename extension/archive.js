// What is inside a zip file being downloaded: every file's path, size and whether
// it is password-protected, with known-bad signatures checked inside (including
// zips inside zips, up to three levels). Lets the model see that "invoice.zip"
// holds "invoice.pdf.js", and lets a signature match inside an archive block it.
// Only reads; nothing is written or run.

// Limits against hostile archives (zip bombs, endless nesting, slow unpacking):
// anything past them is listed as notScanned, never silently skipped.
const archiveLimits = {depth: 3, entries: 200, listed: 30, totalBytes: 50 * 1024 * 1024, seconds: 5};

// The start of a script, web page or other text file, for the model to read:
// by file type, or by content (a "PDF" that is really HTML or a shell script).
// Long numbers are masked, as elsewhere.
const scriptTypes = /\.(js|jse|mjs|cjs|vbs|vbe|wsf|wsh|ps1|psm1|bat|cmd|sh|bash|zsh|command|tool|applescript|py|rb|pl|hta|html?|xhtml|svg|xml|url|desktop|reg|inf|lnk)$/i;
function readableText(name, bytes, max) {
  const text = new TextDecoder("utf-8").decode(bytes.subarray(0, max * 2));
  const looksLikeCode = /^\s*(<!doctype|<html|<svg|<script|<\?xml|#!|@echo|function |var |const |import |\$[a-z_]+ *=)/i.test(text);
  if (!scriptTypes.test(name) && !looksLikeCode) return null;
  const printable = text.replace(/[^\t\n\r\x20-\x7e\u00a0-\uffff]/g, "").length / Math.max(1, text.length);
  if (printable < 0.9) return null;
  return text.replace(/\d{4,}/g, "####").slice(0, max);
}

// Facts from the whole of a web page, SVG or script file being downloaded. The start
// the model reads (readableText) can be harmless filler with the fake sign-in form or
// the script further down, so these are taken from the entire file (up to 2 MB of
// text). Found by pattern matching: nothing is rendered or run. The model judges them.
const factLimits = {chars: 2 * 1024 * 1024, listed: 8, excerpt: 500};
function fileFacts(name, bytes) {
  const head = new TextDecoder("utf-8").decode(bytes.subarray(0, 4000));
  const markupStart = /^\s*(<!doctype html|<html|<svg|<\?xml|<head|<body|<!--)/i.test(head);
  if (!scriptTypes.test(name) && !markupStart && !/^\s*(#!|@echo|function |var |const |import )/i.test(head)) return null;
  const printable = head.replace(/[^\t\n\r\x20-\x7e\u00a0-\uffff]/g, "").length / Math.max(1, head.length);
  if (printable < 0.9) return null;
  const text = new TextDecoder("utf-8").decode(bytes.subarray(0, factLimits.chars));
  const mask = s => s.replace(/\d{4,}/g, "####");
  const hostOf = address => {
    const match = /^\s*(?:https?:)?\/\/([^\/?#:\s"'>]+)/i.exec(address || "");
    return match ? match[1].toLowerCase().slice(0, 80) : null;
  };
  const attr = (tag, name) => new RegExp("\\b" + name + "\\s*=\\s*(\"([^\"]*)\"|'([^']*)'|([^\\s>]+))", "i").exec(tag)?.slice(2).find(v => v !== undefined) ?? null;
  const tags = name => [...text.matchAll(new RegExp("<" + name + "\\b[^>]*>", "gi"))];
  const listed = values => [...new Set(values.filter(Boolean))].slice(0, factLimits.listed);
  const facts = {characters: text.length, ...(bytes.length > factLimits.chars ? {readUpTo: factLimits.chars} : {})};

  const markup = markupStart || /\.(html?|xhtml|svg|hta)$/i.test(name) || /<(form|input|script|iframe)\b/i.test(text);
  if (markup) {
    const forms = tags("form"), inputs = tags("input");
    const passwords = inputs.filter(m => /^password$/i.test(attr(m[0], "type") || ""));
    const masked = (text.match(/-webkit-text-security\s*:\s*(disc|circle|square)/gi) || []).length;
    const cards = inputs.filter(m => /^cc-/i.test(attr(m[0], "autocomplete") || "") ||
      /(card.?(number|num|no)|cvv|cvc|security.?code|expir)/i.test((attr(m[0], "name") || "") + " " + (attr(m[0], "id") || "")));
    const scripts = tags("script");
    const external = scripts.map(m => attr(m[0], "src")).filter(Boolean);
    if (forms.length) facts.forms = {count: forms.length, sendTo: listed(forms.map(m => hostOf(attr(m[0], "action")) || "this file or a relative address"))};
    if (passwords.length) facts.passwordFields = passwords.length;
    if (masked) facts.textBoxesStyledToHideTyping = masked;
    if (cards.length) facts.cardFields = cards.length;
    if (scripts.length) facts.scripts = {inline: scripts.length - external.length, fromSites: listed(external.map(s => hostOf(s) || "relative address"))};
    const frames = tags("iframe").map(m => hostOf(attr(m[0], "src")) || "relative or blank");
    if (frames.length) facts.frames = listed(frames);
    const refresh = tags("meta").find(m => /refresh/i.test(attr(m[0], "http-equiv") || ""));
    if (refresh) facts.metaRefreshTo = hostOf((attr(refresh[0], "content") || "").replace(/^[^=]*=\s*/, "")) || "relative address";
    // Where the first form or password box starts, and the markup there: after a long
    // stretch of filler is how a sign-in form is hidden from a reader of the start.
    const first = [forms[0]?.index, passwords[0]?.index, cards[0]?.index].filter(i => i !== undefined).sort((a, b) => a - b)[0];
    if (first !== undefined) {
      facts.firstFormAt = first;
      facts.formExcerpt = mask(text.slice(Math.max(0, first - 100), first + factLimits.excerpt)).replace(/\s+/g, " ");
    }
  }
  // Code that hides or fetches what it runs, and where it sends things.
  const signs = {eval: /\beval\s*\(/, newFunction: /new\s+Function\s*\(/, atob: /\batob\s*\(/, fromCharCode: /fromCharCode/,
    unescape: /\bunescape\s*\(/, documentWrite: /document\.write(ln)?\s*\(/, redirect: /location(\.href)?\s*=|location\.(replace|assign)\s*\(/,
    sendsData: /\bfetch\s*\(|XMLHttpRequest|sendBeacon|new\s+WebSocket/, longEncodedString: /[A-Za-z0-9+\/=]{400,}/,
    startsPrograms: /powershell|osascript|\bcurl\s+-|\bbash\s+-c|cmd(\.exe)?\s+\/c|WScript\.Shell|ActiveXObject/i};
  const found = Object.keys(signs).filter(k => signs[k].test(text));
  if (found.length) facts.codeSigns = found;
  // Not the format names every SVG or XHTML file declares (xmlns addresses).
  const formatNames = /(^|\.)(w3\.org|purl\.org|ns\.adobe\.com|schemas\.microsoft\.com|schemas\.openxmlformats\.org)$/;
  const sites = listed((text.match(/https?:\/\/[a-z0-9.-]+/gi) || []).map(hostOf).filter(host => host && !formatNames.test(host)));
  if (sites.length) facts.sitesMentioned = sites;
  return facts;
}

function isZip(bytes) {
  return bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
}

// Inflate raw deflate data, giving up past `limit` bytes (zip bombs).
async function inflateRaw(data, limit) {
  const reader = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw")).getReader();
  const chunks = [];
  let size = 0;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      size += value.length;
      if (size > limit) {
        await reader.cancel().catch(() => {});
        return null;
      }
      chunks.push(value);
    }
  } catch {
    return null;
  }
  const out = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) { out.set(chunk, offset); offset += chunk.length; }
  return out;
}

// `match(bytes)` returns a signature name or null.
async function zipContents(bytes, match) {
  const result = {entries: [], fileCount: 0, notes: [], signatureMatch: null};
  const budget = {bytes: archiveLimits.totalBytes, entries: archiveLimits.entries, texts: 5,
                  deadline: Date.now() + archiveLimits.seconds * 1000};
  await readZip(bytes, "", 1, match, result, budget);
  result.entries = result.entries.slice(0, archiveLimits.listed);
  if (result.fileCount > archiveLimits.listed) result.notes.push(result.fileCount + " files; first " + archiveLimits.listed + " listed");
  if (!result.notes.length) delete result.notes;
  if (!result.signatureMatch) delete result.signatureMatch;
  return result;
}

async function readZip(bytes, prefix, depth, match, result, budget) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const u16 = at => view.getUint16(at, true), u32 = at => view.getUint32(at, true);
  // End of central directory: the last 22+ bytes (a comment may follow it).
  let end = -1;
  for (let at = bytes.length - 22; at >= Math.max(0, bytes.length - 65557); at--) {
    if (u32(at) === 0x06054b50) { end = at; break; }
  }
  if (end < 0) { result.notes.push((prefix || "archive") + ": not a readable zip"); return; }
  const count = u16(end + 10);
  let at = u32(end + 16);
  const decoder = new TextDecoder();
  for (let i = 0; i < count && at + 46 <= bytes.length && u32(at) === 0x02014b50; i++) {
    const flags = u16(at + 8), method = u16(at + 10), compressed = u32(at + 20), size = u32(at + 24);
    const nameLength = u16(at + 28), extraLength = u16(at + 30), commentLength = u16(at + 32), local = u32(at + 42);
    const name = decoder.decode(bytes.subarray(at + 46, at + 46 + nameLength));
    at += 46 + nameLength + extraLength + commentLength;
    if (name.endsWith("/")) continue; // a folder
    const path = prefix + name;
    result.fileCount++;
    const entry = {path: path.slice(0, 160), size};
    result.entries.push(entry);
    if (flags & 1) { entry.passwordProtected = true; continue; }
    if (--budget.entries < 0 || size > budget.bytes || Date.now() > budget.deadline ||
        local + 30 > bytes.length || u32(local) !== 0x04034b50) {
      entry.notScanned = true;
      continue;
    }
    // The name before the file must match the directory's: a zip where they differ
    // shows a scanner one file and the program that unpacks it another.
    const localName = decoder.decode(bytes.subarray(local + 30, local + 30 + u16(local + 26)));
    if (localName !== name) {
      entry.mismatched = true;
      result.notes.push("names in the archive disagree (" + path.slice(0, 60) + "): a sign of a crafted archive");
    }
    const start = local + 30 + u16(local + 26) + u16(local + 28);
    const raw = bytes.subarray(start, start + compressed);
    const data = method === 0 ? raw : method === 8 ? await inflateRaw(raw, Math.min(size, budget.bytes)) : null;
    if (!data) { entry.notScanned = true; continue; }
    budget.bytes -= data.length;
    const text = budget.texts > 0 ? readableText(name, data, 1200) : null;
    if (text) { entry.text = text; budget.texts--; }
    const signature = await match(data);
    if (signature) {
      entry.signatureMatch = signature;
      result.signatureMatch ??= signature + " (inside the archive: " + entry.path + ")";
    }
    if (isZip(data)) {
      if (depth < archiveLimits.depth) await readZip(data, path + "/", depth + 1, match, result, budget);
      else entry.notScanned = true;
    }
  }
}
