// The extension's real code, run as Safari runs it, for the test harnesses
// (run.mjs: the offline red team; ../realsites/run.mjs: live everyday sites).
//
// - startExtension: the background scripts in this process, with a stand-in for
//   the browser's extension APIs. Its "native app" calls go to `native`.
// - wirePage: connects a Playwright page to that background as one tab:
//   pagehooks.js in the page's own context, inspector.js in an isolated world.
import {readFileSync} from "node:fs";

export async function startExtension({ext, settings, native, screenshot}) {
  const extension = {store: {settings}, listener: null, delivers: new Map()};
  globalThis.document = undefined;
  globalThis.browser = {
    storage: {
      local: {
        get: async keys => Object.fromEntries((keys == null ? Object.keys(extension.store) : [keys].flat())
          .filter(k => k in extension.store).map(k => [k, structuredClone(extension.store[k])])),
        set: async values => { Object.assign(extension.store, structuredClone(values)); },
        remove: async keys => { for (const k of [keys].flat()) delete extension.store[k]; }
      },
      onChanged: {addListener() {}}
    },
    runtime: {
      onMessage: {addListener: fn => { extension.listener = fn; }},
      getURL: p => "https://sso-extension.invalid/" + p,
      sendNativeMessage: async (_, m) => native(m)
    },
    tabs: {
      onRemoved: {addListener() {}},
      get: async id => ({id, active: true, windowId: 1}),
      captureVisibleTab: async () => "data:image/png;base64," + (await screenshot()).toString("base64"),
      // Like the browser: to one frame when frameId is given, otherwise to every frame of the tab.
      sendMessage: async (tabId, message, options) => extension.delivers.get(tabId)?.(options?.frameId, message)
    },
    action: {setBadgeText: async () => {}, setBadgeBackgroundColor: async () => {}},
    scripting: {getRegisteredContentScripts: async () => [], unregisterContentScripts: async () => {}, registerContentScripts: async () => {}}
  };
  // The same scripts, in the same order, as the extension itself loads.
  new Function(JSON.parse(readFileSync(ext + "manifest.json", "utf8")).background.scripts
    .map(f => readFileSync(ext + f, "utf8")).join("\n") +
    "; globalThis.__stats = {flushStats, summarizeStats};")();
  await new Promise(r => setTimeout(r, 300));
  return extension;
}

// Connects a page to the background code as tab `tabId`, like Safari would. Model
// checks and held actions are recorded in `events`. Returns helpers to read and
// press what the extension shows on the page.
export async function wirePage({context, page, tabId, events, extension, ext}) {
  const pagehooks = readFileSync(ext + "pagehooks.js", "utf8");
  const inspector = readFileSync(ext + "inspector.js", "utf8");
  const cdp = await context.newCDPSession(page);
  await cdp.send("Page.enable");
  await cdp.send("Runtime.enable");
  const mainFrameId = (await cdp.send("Page.getFrameTree")).frameTree.frame.id;
  const contextToFrame = new Map(), frameToContext = new Map(), numericFrame = new Map([[mainFrameId, 0]]);
  const frameNumber = id => { if (!numericFrame.has(id)) numericFrame.set(id, numericFrame.size); return numericFrame.get(id); };
  cdp.on("Runtime.executionContextCreated", ({context: c}) => {
    if (c.name !== "sso") return;
    contextToFrame.set(c.id, c.auxData.frameId);
    frameToContext.set(frameNumber(c.auxData.frameId), c.id);
  });
  const evaluateIn = (contextId, expression) => cdp.send("Runtime.evaluate", {contextId, expression}).catch(() => {});
  // Evaluate in the extension's world of every frame (or only the top frame's).
  const inExtension = async (expression, topOnly = false) => {
    const values = [];
    for (const [contextId, frameId] of contextToFrame) {
      if (topOnly && frameId !== mainFrameId) continue;
      const reply = await cdp.send("Runtime.evaluate", {contextId, expression, returnByValue: true}).catch(() => null);
      if (reply?.result?.value !== undefined && !reply.exceptionDetails) values.push(reply.result.value);
    }
    return values;
  };
  const showing = async text => (await inExtension("JSON.stringify(window.__ssoNotes ? __ssoNotes() : [])"))
    .some(json => json.includes(text));
  extension.delivers.set(tabId, (frameId, message) => {
    const expression = "window.__ssoDeliver && __ssoDeliver(" + JSON.stringify(JSON.stringify(message)) + ")";
    if (frameId === undefined) for (const contextId of contextToFrame.keys()) evaluateIn(contextId, expression);
    else if (frameToContext.get(frameId)) evaluateIn(frameToContext.get(frameId), expression);
  });
  await cdp.send("Runtime.addBinding", {name: "__ssoSend", executionContextName: "sso"});
  cdp.on("Runtime.bindingCalled", async ({name, payload, executionContextId}) => {
    if (name !== "__ssoSend") return;
    const {id, message, url} = JSON.parse(payload);
    const frameId = frameNumber(contextToFrame.get(executionContextId) ?? mainFrameId);
    let result = null;
    if (message?.type === "ping") result = {pong: true};
    else {
      try {
        result = await extension.listener(message, {url, frameId, tab: {id: tabId, url: page.url()}}) ?? null;
      } catch (error) {
        result = null;
      }
      if (message?.type === "assess" || message?.type === "gate") {
        events.push({type: message.type, frameId, kind: message.action?.kind, verdict: result?.verdict, decision: result?.decision,
                     needScreenshot: result?.needScreenshot || undefined, at: Date.now()});
      }
    }
    evaluateIn(executionContextId, "__ssoResolve(" + id + "," + JSON.stringify(JSON.stringify(result)) + ")");
  });
  // As in Safari: hooks in the page's own context; the content script in an isolated world.
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", {source: pagehooks});
  await cdp.send("Page.addScriptToEvaluateOnNewDocument", {worldName: "sso", source: `(() => {
    const pending = new Map(); let next = 0; const listeners = [];
    // Test only: the extension draws its banners in closed shadow roots; remember
    // them (in this isolated world) so the harness can read and press them.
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
    window.__ssoResolve = (id, json) => { const done = pending.get(id); pending.delete(id); done?.(JSON.parse(json)); };
    window.__ssoDeliver = json => { const message = JSON.parse(json); listeners.forEach(fn => { try { fn(message); } catch {} }); };
    window.browser = {
      storage: {local: {get: async () => (${JSON.stringify({settings: {coverMode: "moments", skipSites: extension.store.settings?.skipSites || []}, seen: extension.store.seen || {}})})}},
      runtime: {
        getURL: p => "https://sso-extension.invalid/" + p,
        onMessage: {addListener: fn => listeners.push(fn)},
        sendMessage: message => new Promise(resolve => {
          const id = ++next; pending.set(id, resolve);
          __ssoSend(JSON.stringify({id, message, url: location.href}));
        })
      }
    };
  })();\n` + inspector});
  return {inExtension, showing};
}
