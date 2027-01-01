// Checks how model calls handle reasoning models that can't switch reasoning off
// with reasoning_effort "none" (e.g. a llama.cpp server running a model with
// reasoning on): other models are asked exactly as before; a model that reasons
// past its budget, or a server that refuses "none", is asked again with reasoning
// switched off by llama.cpp's limit (thinking_budget_tokens 0), and only if that is
// ignored too, with room to reason. The closer look ("careful") may reason for such
// models only. Empty, cut-off or malformed answers are errors, never a verdict.
// Queued calls whose caller's time ran out are skipped.
// No model or browser needed:  node eval/reasoning-check.mjs
import {readFileSync} from "node:fs";

const ext = new URL("../extension/", import.meta.url).pathname;
const source = readFileSync(ext + "models.js", "utf8") +
  "; return {serverDecide, serverExplain, serverBrand, tasks, settingsReady, reasoningModels, textOnlyModels, inTurn, atMost, tooSlow};";

let failures = 0;
const check = (name, ok, detail = "") => {
  if (!ok) failures++;
  console.log(`  ${ok ? "ok  " : "FAIL"} ${name}${detail ? " (" + detail + ")" : ""}`);
};

const completion = (content, finish = "stop", reasoning = "") =>
  ({status: 200, body: JSON.stringify({choices: [{finish_reason: finish, message: {content, reasoning_content: reasoning}}]})});

// A fresh copy of models.js with a scripted server; returns the requests it saw.
async function load(llm, server, stored = {}, extraSettings = {}) {
  const requests = [];
  const store = {settings: {llm, ...extraSettings}, ...stored};
  globalThis.browser = {
    storage: {local: {get: async key => ({[key]: store[key]}), set: async values => Object.assign(store, values)},
              onChanged: {addListener() {}}},
    runtime: {sendNativeMessage: async (_, m) => {
      if (m.method === "GET") return {status: 200, body: JSON.stringify({data: [{id: "m"}]})};
      const body = JSON.parse(m.body);
      requests.push({...body, timeoutMs: m.timeoutMs, url: m.url, auth: m.headers?.Authorization});
      return server(body, requests.length);
    }}
  };
  const api = new Function(source)();
  await api.settingsReady;
  return {api, requests, store};
}
const custom = {kind: "custom", customUrl: "http://model.test/v1", customModel: "m"};
const input = {signals: {page: {origin: "https://example.com"}}};
const outcome = promise => promise.then(value => ({value}), error => ({error: error.message, cause: error.cause}));

// 1. An ordinary model: one request, exactly as before.
{
  const {api, requests} = await load(custom, () => completion('{"verdict":"safe"}'));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  const q = requests[0];
  check("ordinary model: verdict returned", r.value?.verdict === "safe");
  check("ordinary model: one request, reasoning_effort none, 30 tokens, 30 s",
    requests.length === 1 && q.reasoning_effort === "none" && q.max_tokens === 30 && q.timeoutMs === 30000 && q.temperature === 0,
    JSON.stringify({n: requests.length, effort: q.reasoning_effort, max: q.max_tokens, t: q.timeoutMs}));
  check("ordinary model: strict JSON schema kept", q.response_format?.json_schema?.strict === true);
}

// 2. Ollama: untouched (think:false, no reasoning_effort).
{
  const {api, requests} = await load({kind: "ollama", ollamaUrl: "http://localhost:11434", ollamaModel: "q"},
    () => ({status: 200, body: JSON.stringify({message: {content: '{"verdict":"suspicious"}'}})}));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("ollama: unchanged request", r.value?.verdict === "suspicious" && requests.length === 1 &&
    requests[0].think === false && !("reasoning_effort" in requests[0]) && requests[0].options.num_predict === 30);
}

// A server like the Mistral one: ignores "none" and reasons (running out of a short
// budget) unless the reasoning limit is sent; reasons when asked for a level.
const mistral = verdict => body => body.thinking_budget_tokens === 0
  ? completion(JSON.stringify({[Object.keys(body.response_format.json_schema.schema.properties)[0]]: verdict}))
  : body.reasoning_effort === "none" ? completion("", "length", "I need respond JSON only judging safe suspicious")
  : completion(JSON.stringify({verdict}), "stop", "thinking it through");
const KEY = "custom|http://model.test/v1|m";

// 3. A model that reasons past its budget despite "none" (the Mistral case).
{
  const {api, requests, store} = await load(custom, mistral("malicious"));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("reasons anyway: asked again with reasoning off (limit 0), still 30 tokens and 30 s",
    requests.length === 2 && requests[1].thinking_budget_tokens === 0 && requests[1].reasoning_effort === "none" &&
    requests[1].max_tokens === 30 && requests[1].timeoutMs === 30000,
    JSON.stringify(requests.map(q => [q.reasoning_effort, q.thinking_budget_tokens, q.max_tokens, q.timeoutMs])));
  check("reasons anyway: verdict from the second answer", r.value?.verdict === "malicious");
  check("reasons anyway: remembered across restarts", JSON.stringify(store.reasoningProfiles?.[KEY]) === '{"effort":"none","cap":true}',
    JSON.stringify(store.reasoningProfiles));
  await outcome(api.serverExplain(api.tasks.assess, input, "malicious"));
  check("remembered: explanation goes straight to reasoning off, 400 tokens",
    requests.length === 3 && requests[2].thinking_budget_tokens === 0 && requests[2].max_tokens === 400);
  await outcome(api.serverBrand(input));
  check("remembered: brand question reasoning off, 30 tokens", requests.length === 4 && requests[3].thinking_budget_tokens === 0 && requests[3].max_tokens === 30);

  // The closer look (careful) may reason: lowest level, room and time.
  const careful = await outcome(api.serverDecide(api.tasks.investigate, input, null, null, true));
  const q = requests[4];
  check("careful call: low, no limit, 30+2048 tokens, 120 s",
    careful.value && q.reasoning_effort === "low" && !("thinking_budget_tokens" in q) && q.max_tokens === 2078 && q.timeoutMs === 120000,
    JSON.stringify([q.reasoning_effort, q.thinking_budget_tokens, q.max_tokens, q.timeoutMs]));
  await outcome(api.serverDecide(api.tasks.assess, input));
  check("after a careful call: ordinary calls still reasoning off", requests[5].thinking_budget_tokens === 0);

  // A restart: the stored profile is used from the first call.
  const again = await load(custom, mistral("safe"), {reasoningProfiles: {...store.reasoningProfiles}});
  await outcome(again.api.serverDecide(again.api.tasks.assess, input));
  check("after restart: first call already reasoning off", again.requests.length === 1 && again.requests[0].thinking_budget_tokens === 0);
  // A different model on the same server is not affected.
  const other = await load({...custom, customModel: "other"}, () => completion('{"verdict":"safe"}'), {reasoningProfiles: {...store.reasoningProfiles}});
  await outcome(other.api.serverDecide(other.api.tasks.assess, input));
  check("another model on the same server: unchanged", other.requests[0].reasoning_effort === "none" && !("thinking_budget_tokens" in other.requests[0]));
  // Profiles stored by 0.18.4/0.18.5 (a plain level string) are ignored, not misread.
  const old = await load(custom, () => completion('{"verdict":"safe"}'), {reasoningModels: {[KEY]: "low"}});
  await outcome(old.api.serverDecide(old.api.tasks.assess, input));
  check("old stored profile ignored: asked as an ordinary model first", old.requests[0].reasoning_effort === "none" && !("thinking_budget_tokens" in old.requests[0]));
}

// 4. Ordinary models: careful calls change nothing.
{
  const {api, requests} = await load(custom, () => completion('{"verdict":"safe"}'));
  await outcome(api.serverDecide(api.tasks.investigate, input, null, null, true));
  check("ordinary model, careful call: unchanged request", requests.length === 1 && requests[0].reasoning_effort === "none" &&
    requests[0].max_tokens === 30 && requests[0].timeoutMs === 30000 && !("thinking_budget_tokens" in requests[0]));
}

// 5. A server that ignores the limit too: room to reason, as a last resort.
{
  const {api, requests, store} = await load(custom, body => body.reasoning_effort === "none"
    ? completion("", "length", "still reasoning") : completion('{"verdict":"safe"}', "stop", "thought"));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("ignores the limit: third request low, 2078 tokens, 120 s", r.value?.verdict === "safe" && requests.length === 3 &&
    requests[2].reasoning_effort === "low" && requests[2].max_tokens === 2078 && requests[2].timeoutMs === 120000 &&
    store.reasoningProfiles?.[KEY]?.cap === false, JSON.stringify(requests.map(q => [q.reasoning_effort, q.thinking_budget_tokens, q.max_tokens])));
}
// A server that rejects the limit field: room to reason, no loop.
{
  const {api, requests} = await load(custom, body => "thinking_budget_tokens" in body
    ? {status: 400, body: JSON.stringify({error: {message: "Unrecognized request argument supplied: thinking_budget_tokens"}})}
    : body.reasoning_effort === "none" ? completion("", "length", "r") : completion('{"verdict":"safe"}'));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("rejects the limit field: answered with room to reason", r.value?.verdict === "safe" && requests.length === 3 &&
    requests[2].reasoning_effort === "low" && !("thinking_budget_tokens" in requests[2]));
}

// 6. A server that refuses "none" and lists the levels it accepts.
{
  const {api, requests} = await load(custom, body => body.reasoning_effort === "none"
    ? {status: 400, body: JSON.stringify({error: {message: 'reasoning_effort "none" is not supported by the chat template, supported levels: low, high, max'}})}
    : completion('{"verdict":"safe"}'));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("refuses none: retried once with low and reasoning off", r.value?.verdict === "safe" && requests.length === 2 &&
    requests[1].reasoning_effort === "low" && requests[1].thinking_budget_tokens === 0 && requests[1].max_tokens === 30);
}
{
  const {api, requests} = await load(custom, body => body.reasoning_effort === "none"
    ? {status: 400, body: JSON.stringify({error: {message: 'reasoning_effort "none" is not supported, supported levels: high, max'}})}
    : {status: 400, body: JSON.stringify({error: {message: "nope"}})});
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("refuses none and low: error, no loop", !!r.error && requests.length === 2, r.error);
}
{
  const {api, requests} = await load(custom, () => ({status: 400, body: JSON.stringify({error: {message: "context length exceeded"}})}));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("unrelated 400: error, not retried", !!r.error && requests.length === 1 && r.cause === "status");
}
// A careful call the server rejects (a level it doesn't take): made as an ordinary call.
{
  const {api, requests} = await load(custom, body => body.reasoning_effort === "low"
    ? {status: 400, body: JSON.stringify({error: {message: "invalid reasoning level"}})} : mistral("suspicious")(body),
    {reasoningProfiles: {[KEY]: {effort: "none", cap: true}}});
  const r = await outcome(api.serverDecide(api.tasks.investigate, input, null, null, true));
  check("careful call rejected: answered as an ordinary call", r.value?.verdict === "suspicious" && requests.length === 2 &&
    requests[1].thinking_budget_tokens === 0, JSON.stringify(requests.map(q => q.reasoning_effort)));
}

// 7. Bad answers after the retry are errors, never a verdict.
const bad = {
  "still reasoning": completion("", "length", "...".repeat(1000)),
  "cut-off JSON": completion('{"verdict":"sa', "length"),
  "malformed JSON": completion("safe"),
  "unexpected value": completion('{"verdict":"fine"}'),
  "wrong key": completion('{"result":"safe"}'),
  "empty": completion(""),
  "unclosed think block": completion("<think>the page is safe", "stop"),
  "not JSON at all": {status: 200, body: "<html>login</html>"}
};
for (const [name, reply] of Object.entries(bad)) {
  const {api, requests} = await load(custom, body => body.thinking_budget_tokens === 0 ? reply
    : body.reasoning_effort === "none" ? completion("", "length", "r") : reply);
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("reasoning off, " + name + ": error, no verdict", !!r.error && !r.value, r.error || JSON.stringify(r.value));
  const careful = await load(custom, () => reply, {reasoningProfiles: {[KEY]: {effort: "none", cap: true}}});
  const c = await outcome(careful.api.serverDecide(careful.api.tasks.investigate, input, null, null, true));
  check("careful, " + name + ": error, no verdict", !!c.error && !c.value, c.error || JSON.stringify(c.value));
}
// The same bad answers from an ordinary model: still errors, and no reasoning retry for a non-empty answer.
{
  const {api, requests} = await load(custom, () => completion('{"verdict":"sa', "length"));
  const r = await outcome(api.serverDecide(api.tasks.assess, input));
  check("ordinary model, cut-off JSON: error, not mistaken for reasoning", !!r.error && requests.length === 1);
}

// 8. Images still drop for text-only models.
{
  const {api, requests} = await load(custom, body => {
    if (Array.isArray(body.messages[1].content)) return {status: 400, body: JSON.stringify({error: {message: "image input is not supported"}})};
    return mistral("safe")(body);
  });
  const r = await outcome(api.serverDecide(api.tasks.assess, input, "data:image/jpeg;base64,AAAA"));
  check("text-only reasoning model: answer without the screenshot", r.value?.verdict === "safe" && r.value?.withScreenshot === false,
    JSON.stringify(requests.map(q => [q.reasoning_effort, q.thinking_budget_tokens, Array.isArray(q.messages[1].content)])));
}

// 9. Time limits: a queued call whose caller gave up is skipped; atMost returns in time.
{
  const releases = [];
  const {api, requests} = await load(custom, () => new Promise(resolve => releases.push(() => resolve(completion('{"verdict":"safe"}')))));
  const lane = {tab: 1, urgent: true};
  const slow1 = api.serverDecide(api.tasks.assess, input, null, lane);
  const slow2 = api.serverDecide(api.tasks.assess, input, null, {tab: 2, urgent: true});
  await new Promise(r => setTimeout(r, 20));
  const late = outcome(api.serverDecide(api.tasks.gate, {action: {kind: "download"}}, null, {tab: 3, urgent: true, deadline: Date.now() + 50}));
  const started = Date.now();
  const raced = await api.atMost(late, 100);
  check("atMost: gives up in time", raced === api.tooSlow || Date.now() - started < 200);
  await new Promise(r => setTimeout(r, 100));
  releases.forEach(release => release()); await slow1; await slow2;
  const r = await late;
  check("queued past its deadline: skipped, not sent", r.cause === "timeout" && requests.length === 2, JSON.stringify([r, requests.length]));
}

// 10. A second-opinion model: careful calls (the closer look) go to it; everything else,
// and a second model that can't be reached, goes to the main model.
{
  const second = {secondOpinion: {customUrl: "http://second.test/v1", customModel: "sec", apiKey: "k2"}};
  const {api, requests} = await load(custom, body => completion(JSON.stringify({verdict: body.model === "sec" ? "suspicious" : "safe"})), {}, second);
  const first = await outcome(api.serverDecide(api.tasks.assess, input));
  const closer = await outcome(api.serverDecide(api.tasks.investigate, input, null, null, true));
  check("second opinion: first look on the main model", first.value?.verdict === "safe" && requests[0].url.startsWith("http://model.test/"));
  check("second opinion: closer look on the second model, with its own key",
    closer.value?.verdict === "suspicious" && requests[1].url === "http://second.test/v1/chat/completions" &&
    requests[1].model === "sec" && requests[1].auth === "Bearer k2" && /sec/.test(closer.value.source), JSON.stringify(requests[1]?.url));
  const down = await load(custom, body => body.model === "sec" ? {status: 401, body: "{}"} : completion('{"verdict":"safe"}'), {}, second);
  const r = await outcome(down.api.serverDecide(down.api.tasks.investigate, input, null, null, true));
  check("second opinion not set up right: main model answers", r.value?.verdict === "safe" && down.requests.length === 2 &&
    down.requests[1].model === "m");
  const bad = await load(custom, body => body.model === "sec" ? completion('{"verdict":"fine"}') : completion('{"verdict":"safe"}'), {}, second);
  const b = await outcome(bad.api.serverDecide(bad.api.tasks.investigate, input, null, null, true));
  check("second opinion with a bad answer: error, never a verdict", !!b.error && !b.value);
}

console.log(failures ? `\n${failures} failed` : "\nall passed");
process.exit(failures ? 1 : 0);
