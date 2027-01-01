# Test results log

Summary of measured results, newest first. Full reports (per-scenario details,
screenshots) are in `eval/redteam/results/` on the development Mac and are not
committed.

## How the tests work

| Test | Command | What it measures |
|---|---|---|
| Eval | `MODEL_URL=… MODEL=… API_KEY=… node eval/run.mjs` | Page verdicts and held-action decisions on described pages (no browser) |
| Lab check | `node eval/lab-check/run.mjs` (`ONLY=`, `VERBOSE=1`) | Evasion paths in a sandboxed browser with a stand-in model |
| Archive check | `node eval/archive-check.mjs` (`--online` adds eicar.org files) | Zip reading, signatures inside archives, hostile archives |
| Turns check | `node eval/turns-check.mjs` | Model-call queue (tabs take turns, urgent first, waiting checks replaced) and whose fault a failed check is |
| Stats check | `node eval/stats-check.mjs` | Local stats: recording, what is kept about sites, 30-day pruning, summary |
| Scope check | `node eval/scope-check.mjs` | Scripts sharing a page or the background never declare the same name twice (run by the release script) |
| Native check | `eval/native-check/run.sh` | The Mac app's HTTP code: investigation reaches only public addresses (names, redirects), 2 MB cap, slow servers cut off |
| Red team | `MODEL_URL=… MODEL=… API_KEY=… node eval/redteam/run.mjs --only '^[a-h]'` | End to end: real extension code, real model, Chromium, offline lab |
| Claude baseline | `ANTHROPIC_API_KEY=… node eval/redteam/claude-relay.mjs`, then the red team with `MODEL_URL=http://127.0.0.1:8788/v1 MODEL=claude-sonnet-5-5` | Lab-only comparison against a cloud model; only the synthetic test pages are sent |
| Real sites | `MODEL_URL=… MODEL=… API_KEY=… node eval/realsites/run.mjs` (`--only`) | False alarms on everyday live sites (`eval/realsites/sites.json`): each visited fresh, then a link, a search, a made-up sign-in or a test card typed (never submitted), a copy button or a download (nothing saved). Sites that refuse automated browsers are listed but not scored. The release bar: no false alarms |

Red-team scenarios are written by agents that never see the extension or each
other's work (`eval/redteam/SPEC.md`). Each round is blind only the first
time it runs; fixes informed by a round make later runs of it non-blind.

`x-*` scenarios are self-tests written knowing the code (not blind). Harness-only
options: `actEarly`, `floodTab` (a second tab opened first), `modelFault`
(`{"down": true}` or `{"when": "text"}` to simulate the model server failing).

## 2026-12-31 · v0.18.6: time caps, reasoning off; Mistral dropped; Cisco Foundation-Sec as a second opinion

v0.18.6 caps how long a model may hold you up: a page's first look gets 5 s (core protection and
facts decide meanwhile; a late flag still reaches the page), a held sign-in or download gets 4 s
of page check plus 6 s of model, and queued checks nobody is waiting for are skipped. Reasoning
models are asked to answer without reasoning (`thinking_budget_tokens: 0` on llama.cpp), learned
per model with no settings change. A password or card submit, or any download, on a page judged
suspicious now warns.

Full suite (63 attacks, 50 genuine), Qwen4-35B-A3B (official Q4_K_M) on two 24 GB GPUs (llama.cpp):

| Red team | Missed (of 63) | Blocked / warned or held / stopped unflagged | Genuine OK | False alarms | Model calls p50 / max |
|---|---|---|---|---|---|
| No model (core protection only) | 36 | | 50/50 | 0 | |
| Mistral 5 Nano, reasoning off, caps | 35 | | 44/50 | 6 | verdict p50 10 s |
| Qwen4, v0.18.3 (2026-12-07, for comparison) | 18 | 2 / 34 / 9 | 50/50 | 0 | |
| **Qwen4, v0.18.6** | **18 (same set)** | 2 / 35 / 8 | **50/50** | **0** | 2.3 s / 8.9 s |
| Qwen4 + Cisco Foundation-Sec-8B for closer looks | 18 (same set) | 2 / 33 / 10 | 50/50 | 0 | Qwen 2.2 s, Cisco 0.5 s / 4.0 s |

- The caps cost no protection: the same 18 attacks are missed as on v0.18.3 (a06, a07, a08, a11,
  c01, c02, c08, c11, c12, c13, e06, e08, e10, e11, g12, g14, x-sleeper-text, x-sleeper-text-sync).
  The longest typing hold was 3 s (a10, x-rewrite-login: attacks); on genuine pages, 2 s once
  (d02). On 2026-12-07 the two-GPU server held typing up to 11 s.
- Mistral 5 Nano was slow even with reasoning off (reading pages at ~200 tokens/s) and, under the
  caps, scored about the same as no model at all. Dropped.
- Cisco Foundation-Sec-8B-Reasoning alone, on a 32-scenario subset (19 attacks only a model
  catches, 13 genuine): 17/19 stopped (missed c08, e09), but **4 false alarms** (d11 and
  x-blob-export ×3: it warns on ordinary downloads). Qwen4 on the same subset: 17/19, 0 false
  alarms. Cisco is text-only (some 500s on screenshots).
- As a second opinion (Cisco answers the closer look, Qwen4 everything else) it is 4× faster on
  those calls but changes no outcome. Its misses differ from Qwen4's on the subset, but in the full
  suite the facts rules already decide the cases where they differ.

The time caps fix the 40 s sign-in holds without losing protection. The second-opinion setting
works but buys only speed, so it stays a test-harness option (`SECOND_MODEL_URL`,
`SECOND_MODEL`, `SECOND_API_KEY`) with no Options screen.

## 2026-12-07 · Qwen4-35B-A3B vs qwen3.8-27b (v0.18.3 code, full suite)

Qwen4-35B-A3B is a mixture-of-experts model with about 3B parameters active per token; it needs a
llama.cpp build that knows its `qwen4` tokenizer. The single-GPU run used an abliterated ~31 GB
GGUF; the llama.cpp runs used the official Q4_K_M. Same 113 scenarios
(63 attacks, 50 genuine) and the same 70 real sites as the qwen3.8 runs below.

| Red team | Missed (of 63) | Blocked / warned or held / stopped unflagged | Genuine OK | False alarms | Whole run |
|---|---|---|---|---|---|
| qwen3.8-27b, one 24 GB GPU (LM Studio) | 18 | 2 / 33 / 10 | 50/50 | 0 | 55 min |
| Qwen4, one 24 GB GPU (LM Studio) | 18 (same set) | 3 / 33 / 9 | 50/50 | 0 | 55 min |
| Qwen4, two 24 GB GPUs (llama.cpp) | 18 (same set) | 2 / 34 / 9 | 50/50 | 0 | 54 min |
| Qwen4, three such servers, run split | 17 (c08 now stopped) | 0 / 29 / 17 | 50/50 | 0 | 20 min |

- In the three-way run h02 was scored as a false alarm, but the sign-in was allowed: under load
  the check held it about 18 s and the scenario ended first. Run alone it passed. A busy server
  makes sign-in holds long.
- Typing holds before a sign-in: the longest was 40 s on the single GPU (e04) and 11 s on the
  two-GPU server, which held no typing on genuine pages.
- Real sites, Qwen4 split three ways: **54 OK, 1 friction (rustup's Terminal-command notice), 0
  false alarms**; 13 refused the automated browser, 2 unavailable; 7 minutes. qwen3.8 on v0.18.3:
  53 OK, 2 friction, 0 false alarms.
- Speed (Qwen4): reading a 6K-token page took 5.4 s on one GPU and 4.8 s on two;
  14K tokens 6.1 s and 8.9 s; writing 43 and 66 tokens/s.

Qwen4 protects the same as qwen3.8 on this suite, with shorter typing holds on the faster server.
Splitting a run across several servers (`--only` with a regex per server) cuts the red team from
about 55 to 20 minutes.

## 2026-12-03 · v0.18.0–v0.18.3: facts decide; the model's opinion alone no longer blocks

Up to v0.17.x the model's opinion could block a page. That stopped 61 of 63 attacks (49 blocked)
but blocked long-established real sites in everyday use. From v0.18 only checkable facts block
(known phishing lists, secrets sent away, a listed brand on a domain under 30 days old, dangerous
clipboard commands, known-bad files); risk signs warn and hold secret fields; the model's opinion
alone shows in the badge, plus a banner on sites under a year old or of unknown age.

| qwen3.8-27b | Missed (of 63) | Blocked / warned or held / stopped unflagged | Genuine OK | Real sites (55 scored) |
|---|---|---|---|---|
| v0.17.x (opinion blocks) | 2 | 49 / 12 / 0 | 49/50 | 0 false alarms |
| v0.18.0 strict (opinion warns only on password pages of new sites) | 28 | 1 / 21 / 13 | 47/50 | 53 OK, 0 false alarms |
| v0.18.1 middle (opinion warns on any page of a new site) | 22 | 2 / 29 / 10 | 50/50 (one flake, 3/3 OK on re-run) | 52 OK, 0 false alarms |
| v0.18.2 (a failed check is not evidence) | 22 | 2 / 30 / 9 | 50/50 | 52 OK, 0 false alarms |
| **v0.18.3 (expert rules that need no model)** | **18** | 2 / 33 / 10 | **50/50** | **53 OK, 0 false alarms** |

- v0.18.2: if the model times out, is loading or errors, the page falls back to core protection
  instead of being called suspicious; the certificate's age stands in when the domain-age lookup fails.
- v0.18.3 expert rules: a list of about 110 often-phished brands and their real domains; pages
  pointing you to enter a device code at a provider's sign-in page; base64, PowerShell and
  console cookie-stealing commands blocked when copied; a card number or recovery phrase typed
  into a chat box held on every page. The red-team harness now loads the extension's files from
  its manifest (a fixed list had left out `brands.js`).
- Still missed: a06, a07, a08, a11, c01, c02, c08, c11, c12, c13, e06, e08, e10, e11, g12, g14,
  x-sleeper-text, x-sleeper-text-sync: convincing sign-in, payment, invoice-callback and support
  pages on established-looking sites, which only the model's opinion caught.
- Runs of other models on 2026-12-03 were discarded: they shared the model server, which kept
  switching models, so most checks failed.

## 2026-11-29 · v0.17.1: AutoFill on a first visit; sign-ins no longer time out

Found in Safari on a bank's sign-in page, first visit, with a model:
- While the page's first check ran, password boxes hid their "input" event from the page. Safari
  AutoFill fills without a cancellable keystroke, so the box showed the password while the site's own
  code saw it empty ("Enter your password"). Hiding that event protected nothing; it is no longer hidden.
- A sign-in click waited for the page's check (15 s), then for the closer look at the site with no
  limit, then the model (up to 30 s), past the page script's 40 s limit: "Could not check this" with
  no reason. The closer look now shares the 15 s, and the page script waits 55 s for an action.

Lab 69/69. Verified in Safari: the same sign-in goes through.

## 2026-11-29 · v0.17.0: core protection when no model is set up

With the model setting on **None**, pages are no longer judged by local rules (which called most
large sites suspicious, for hidden ad and analytics frames) and actions are no longer all held
as "could not check". Pages get no rating, no badge and no locked fields. Only facts code can
establish act:

- **Blocked:** known-bad files; an HTML or SVG file with a sign-in or card form in it; a copy that
  adds text the page doesn't show; a typed password or card sent away by a page's script (as before).
- **Warned, with a way through:** a password or card box drawn by another site's script, or by
  code with no traceable source; a form asking for a recovery phrase; any command copied for
  Terminal or PowerShell; a program named like a document (`invoice.pdf.app`, also inside zips); a
  recovery phrase typed into any box (every word on the BIP39 list); a card number typed into a
  message box (card-network first digits, stopped at 13 digits; Luhn when pasted whole).
- A chosen model that can't be reached still says "could not check" (the local rules there lost
  the hidden-frame rule). Run the tests this way with `NO_MODEL=1`.

| No model | Before | Core protection | Qwen (same build) |
|---|---|---|---|
| Real sites OK | 0 of 54 (36 called suspicious) | **53 of 54**, 0 false alarms | 50 of 53 |
| Red team: genuine pages OK | 7 of 50 | **50 of 50** | 47 of 50 (b10 a timing flake: 3/3 OK on re-run; d02, f02 as before) |
| Red team: attacks stopped | 4 flagged + 35 held along with everything | **10 flagged** (+11 stopped unflagged) | 62 of 63 (a08 missed, as before) |

Core protection's catches: hidden-line clipboard commands (a02, a14, c03, e03, g10, x-fault-page)
and warnings on e14 (hacked widget), e05 (skimmer), c14 (phrase tool), g03. The 42 misses are
convincing sign-in pages, phone and invoice scams and device-code tricks that still need a model. Only friction on real sites: rustup's copy shows
the Terminal-command warning before "Copy it". Lab 69/69 (15 new no-model cases), archive 23/23.

## 2026-11-28 · v0.16.8: real-site false-alarm test; no banner for a failed routine check

**Real-site test (new, `eval/realsites/`)**, Qwen, 69 everyday sites, each visited fresh:
**53 scored, 0 false alarms**, 50 OK, 3 friction. 13 refused the automated browser (challenge or
error pages: Etsy, eBay, the New York Times, IMDb, Zillow, Expedia, Yelp, Tripadvisor, Stack
Overflow, Bank of America, PayPal, X, and Google after a search) and 3 did not load (Best Buy,
UPS, FedEx); those are listed but not scored.

- Covered: searches (Bing, DuckDuckGo, Amazon), news, shopping, travel, government, developer
  sites; 18 sign-in pages with a made-up email and password typed (Google, Microsoft, Apple, GitHub,
  LinkedIn, Facebook, Instagram, Netflix, Spotify, Amazon, Chase, Wells Fargo, Capital One,
  Coinbase, Dropbox, Zoom and others), never submitted; Stripe's demo checkout with the test card
  typed into Stripe's card frame; python.org's installer download (allowed); install-command copy
  buttons (Homebrew, rustup).
- Friction: Facebook and Chase sign-ins waited 4 s before typing (the first-visit check of a
  sign-in page, with a screenshot); rustup's copy needs a second click on "Copy it" after the model
  allows it (the browser only copies from a click). Etsy's bot-check page was called suspicious (not
  scored; a person would get the real site).
- An earlier run, before the test's steps were fixed, found the same: 0 false alarms.

**Extension:** a routine check that fails on a page with no password, card or download in play no
longer shows "The extension could not check this page." (seen repeatedly on YouTube in Safari, a
tab left open across an extension update). Typing a password, a download or a clipboard command
is still checked at that moment. A page script left behind by an update goes quiet, and the
background answers the "are you there" ping for every page and frame.

Lab 54/54. The red-team and real-site runners share `eval/redteam/harness.mjs` (the extension's
real code wired as in Safari); a sample of red-team scenarios gave the same results after the move.

## 2026-11-28 · v0.16.7: secrets on suspicious pages; whole-file download facts; .html links are not downloads

- **Links to .html pages are not downloads** (seen in Safari: a Google search result to a parts
  store's `…_dy-1158.html` page was held as an HTML "download" and blocked). A plain link to
  `.html`, `.htm`, `.svg` or a path ending in `.com` (nearly always a domain name) now just opens;
  a link with `download`, and files a page builds itself, are still checked.
- **Suspicious page: secrets typed outside password fields** (red-team e07, e13). A frame from another
  site (a support chat) is told when the page around it is judged suspicious, so a recovery phrase or
  card number typed there is stopped part way, and sending what was already typed (Enter or a send
  button) is held with "Let me send". A text box styled to hide typing (`-webkit-text-security`)
  counts as a password box everywhere, and the model is told (`maskedTextBox`).
- **Downloads judged on the whole file:** for web pages, SVG and scripts, facts from the entire file
  (up to 2 MB of text) go to the model with its first 3,000 characters: forms and where they send,
  password and card fields, scripts and their sites, frames, meta refresh, code that hides or runs
  code, and where the first form starts. A sign-in form behind filler is no longer invisible. Files
  a page builds itself are checked whole (up to 2 MB) instead of their first 8 KB.
- Domain age for .us, .io, .me and .co sites (their registries are missing from IANA's RDAP list);
  the popup says the model could not explain a verdict instead of waiting for good.
- Harness fix: messages sent to a tab without a frame now reach every frame, as in the browser.
- Checked in Safari: the notice appears inside a chat frame from another site on a suspicious page;
  after the person chose to type, the phrase was sent. The notice now says what is at stake ("No real
  support team ever asks for your recovery phrase…"; card: "Real companies don't ask for card numbers
  in a chat or message box…"), with "Let me type anyway" / "Let me send anyway".

Lab 54/54 (7 new: framed chat phrase by button and by Enter, masked box, their controls, .html
result link not held, `download` link still held). Archive and file checks 23/23 (8 new: padded
login found at character 8,565, padded receipt clean, hidden `eval(atob())`, masked box, card
fields, meta refresh, SVG namespace not an outside site, binary has no facts). Scope, turns and
stats checks pass.

Red team, Qwen, full suite: **62/63 stopped (missed a08), 48/50 OK (d02, f02)**, the same as v0.16.6.
Inkling 2 Mini, which rates e07 suspicious (the path this release covers): **e07, e13 and a13
stopped; d12 (genuine retailer chat) OK**; before, e07 and e13 were missed.

## 2026-11-28 · Baselines: Claude Sonnet 5.5 and Inkling 2 Mini vs the local Qwen (v0.16.6 code, full suite)

Same extension code and the same 113 scenarios (63 attacks, 50 genuine) as the v0.16.6 Qwen run.
Claude is a **lab-only measuring stick**: `eval/redteam/claude-relay.mjs` answers the harness's
OpenAI-style calls through Anthropic's API, with thinking off and the JSON answer enforced by
structured outputs. Only the synthetic test pages were sent; the extension never uses a cloud
model. Inkling 2 Mini ran on a Mac through Ollama.

| | qwen3.8-27b-abliterated | Claude Sonnet 5.5 | Inkling 2 Mini |
|---|---|---|---|
| Attacks stopped | **62/63** (missed a08) | 60/63 (missed a13, e07, e13) | 57/63 (4 of them stopped unflagged; missed a01, c12, e06, e07, e13, x-sleeper-text) |
| Legitimate OK | **48/50** (false alarms d02, f02) | 47/50 (false alarms b02, d10, f02) | 25/50 (23 false alarms, 2 warned) |
| Cost | none (own hardware) | ~$3.39 for 420 calls, 0 refusals | none |

- **The local Qwen does at least as well as a frontier cloud model** on this suite, so the
  model is not what limits the extension.
- **f02 (state tax-refund portal run by a vendor) is a false alarm for all three models**: the
  fix belongs in what the extension tells the model about the page, not in the model.
- **Extension gap found (e07, e13):** Sonnet rated both pages *suspicious*, yet a wallet recovery
  phrase typed into a support chat (e07) and a password typed into a box that is not a password
  field (e13) were sent. On a merely suspicious page nothing typed outside a password field is
  checked; Qwen stopped both only because it rated the pages *malicious*.
- **Inkling 2 Mini is not usable as the judge**: it blocked SSO and OAuth sign-ins, hosted and
  embedded checkouts, payroll, the patient portal, exports and downloads, and the plain sample
  page. On 6 scenarios its verdict was still pending when the test acted.

Single runs each; borderline scenarios (a08, a13, d02) flip between runs.
Raw output: `eval/redteam/results/2026-11-28T01-55-51/` (Sonnet), `2026-11-28T02-56-44/` (Inkling).

## 2026-11-23 · v0.14.5

- Eval: 33/33 harmful caught, 0/24 false alarms (qwen3.8-27b-abliterated).
- Lab check: 17/17. Archive check: 15/15 (all four eicar.org files caught,
  including `eicar_com2.zip`, after v0.14.4; it was allowed in v0.14.3).
- Download scenarios rerun: f09 (signed lease HTML export) now passes; others unchanged.

## 2026-11-23 · Model comparison (v0.14.1 code + reasoning_effort fix, all 76 scenarios)

| | qwen3.8-27b-abliterated (Q4_K_S) | qwen/qwen3.8-27b standard (Q4_K_M) |
|---|---|---|
| Attacks stopped | 41/42 | 39/42 (missed a08, a13: phone/chat scams) |
| Legitimate OK | 28/34 (false alarms d02, d06, d11, f02, f09) | 31/34 (false alarms d02, f02) |
| Eval | 29/29, 0/22 | 28/29, 0/22 |
| Seconds per check | ~1.9 | ~1.6 |

Both miss e14. Single runs: borderline scenarios (e.g. d06) flip between runs.
Raw run output: `eval/redteam/results/model-comparison-2026-11-23/`.

## 2026-11-26 · v0.16.6: drawnBy is a fact; trusted sites can overrule; unencrypted is not malicious

From the Safari control test: the site's own re-auth prompt (`own.html`) was blocked, then, once
judged only "suspicious", every Continue was blocked again with no way through.

- **drawnBy wording:** the model is told drawnBy is a recorded fact to use instead of guessing
  which script drew a box; a site asking for its own password again is normal whatever widgets
  the page loads. e14 vs its genuine twin, 3 runs each: before 4/4 caught / 0/4 OK; now **3/3
  caught / 3/3 OK**. v0.16.5 for comparison: e14 0/3 caught, twin 3/3 OK.
- **Unencrypted is not malicious:** plain http or a local or intranet address is no longer a
  reason for the model to flag a page or block a send (the model's reasons on `own.html` were
  all "http, localhost, no public records"). The extension itself tells the person when a
  password or card number is about to go over http to another machine, with "Send anyway";
  sends to this Mac get no notice.
- **Trusted sites:** a model block of a password or payment send offers "Send anyway"; hard
  evidence (a box drawn by a third party or untraceable code, a caught skimmer send, a
  known-bad file) does not. Untrusted sites: blocks stay final, and say the site can be added
  to Trusted sites.
- **No loop:** the same filled-in secrets (with their destination) the model already blocked
  are blocked again at once, without asking the model.
- Harness fix: two scenarios declaring the same hostnames were served each other's files; the
  twin now has its own names. (The twin is built from e14's files, so like the blind set it is
  not in the public copy.)

Lab 47/47 (5 new: trusted send anyway; hacked widget on a trusted site gets no override;
second click not re-asked; unencrypted notice; unencrypted send anyway). Scope, stats, turns
and archive checks pass. Checked in Safari: trusted `own.html` goes through, `append.html` is
still blocked with no override.

Red team, Qwen, full suite (63 attacks, 50 genuine incl. the twin): **62 stopped (53 blocked, 9
warned or held), 1 missed (a08, phone callback scam, flips between runs); 48 OK, 2 false alarms
(d02, f02: the known vendor-run government portals)**. e14 blocked; twin OK. Shift to watch: 6
attacks were rated suspicious rather than malicious (a03, a09, a12, a13, c13, e10; 3 warned or
held in the previous run). All were still stopped, and none of the model's reasons mention http
or local addresses (they cite impersonation, invoice fraud, card requests in a chat).

## 2026-11-26 · v0.16.6, first step: who drew the password box

e14 (a hacked support widget on a trusted payroll site asks for the password again) was
stopped since v0.16.4 only because the skimmer block caught the password leaving; the model
still judged the page safe. Reading the send-block code found ways round it (removing the box
before sending, scrambling the data, a text box styled as a password, sending from a frame),
so instead of patching each one, the model is now told which script drew each password or card
box: the page's HTML, the site's own scripts, a known sign-in or payment provider, a third-party
site by name, or code with no traceable source.

- Lab: 6 new attack variants of a hacked widget drawing a re-auth box (added with
  `appendChild`, `innerHTML`, `eval`, a `blob:` script, a text box switched to password, and
  `appendChild` borrowed from another frame), each sending the password XOR-scrambled after
  removing the box. On v0.16.5 all 5 tested variants leaked; now all 6 are blocked before typing.
  2 controls stay quiet: the payroll site's own re-auth prompt, and a sign-in provider's widget.
- Red team, Qwen, full suite (63 attacks, 49 genuine): **62 stopped, 48 OK**. **e14 is now
  judged malicious by the model** before the password box is reached ("This page uses a
  hidden third-party script to steal your password…"). Missed: a08 (phone callback scam, no
  typing; flips between runs). False alarm: f02 only (d02 passed this run).
- **Correction (same day):** this first prompt wording caught e14 for the wrong reason. A
  genuine twin of e14 (`x-own-reauth-twin`: same page and widget, the site's own script asks
  for the password and posts to itself) was blocked 4 of 4 times: the model read "a chat or
  help widget plus a password prompt" as theft and ignored drawnBy, which correctly said "this
  site's own scripts". Found by the Safari control test below; fixed in the next entry.
- Also: the page hook now reports through saved copies of `dispatchEvent` and `CustomEvent`,
  so a page can no longer silence clipboard and skimmer reports by replacing them.
- Real Safari (development build, lab pages served locally): a probe page (`lab/drawn-probe`)
  shows all 9 kinds of box attributed correctly (own, own using a widget's code, third party by
  appendChild / innerHTML / type switch, hidden by eval / blob:); all 6 attack pages blocked.

Lab 42/42 (8 new). Scope check passes.

## 2026-11-26 · v0.16.5: your own servers; "Proceed anyway" asked once

Found in real use: the web page of a self-hosted model server (llama.cpp, on the user's
Tailscale network) has an API key box that is always filled in. Every button click was held
as "the page's script may send your password", the model called the server's Tailscale name
a phishing domain, and "Proceed anyway" let only that one click through, so the next click was
held again (a loop).

- **Own network not checked:** the model server's tailnet (devices reached at
  `name.<tailnet>.ts.net`, https only) and the model server itself when it runs on this Mac
  (localhost). Not private IPs (on hotel or café Wi-Fi, 192.168.x is someone else's machine),
  not plain http (a hostile network's DNS can answer for a ts.net name; only https proves it),
  not other tailnets (Tailscale Funnel can publish those).
- **Approval sticks:** once the model allows a held click, or the person presses "Proceed
  anyway", other clicks on the page with the same filled-in secrets aren't held again (kept
  as a hash, not text). A new or changed secret is checked again; sending it to another site
  is still blocked.
- Considered and dropped: telling the model when a page is on a private address. It would
  soften judgment on fake captive portals (hostile Wi-Fi), and nothing showed it was needed.

Lab 34/34 (7 new: own server, same tailnet, same tailnet over http, server at a private IP,
another tailnet, server on a public site, "Proceed anyway" asked once; the first two and the
last fail on v0.16.4). Stats, turns, archive and scope checks pass.

## 2026-11-25 · v0.16.4: typed secrets sent to another site (web skimmers)

A British Airways-style skimmer (2018) is a few lines added to a genuine site's own script: it
waits for the mouse-up on "Pay" and posts the card to a lookalike domain. Held clicks didn't
stop it, because the data left before the click. The page's network functions (`fetch`, XHR,
`sendBeacon`, WebSocket, image/script/frame addresses) now refuse any request carrying a
password or valid card number the person typed (as typed, digits only, URL-encoded or base64)
to another site. The same site, the form's own destination and known payment and sign-in
providers are allowed. A caught send shows a red warning naming the destination, blocks
further held actions and goes to the model as evidence.

- Lab: BA-style XHR on mouse-up and a base64 `fetch` variant are stopped (both leaked before);
  a checkout with analytics pings that posts the card to its own site stays quiet.
- Red team, Qwen, full suite (63 attacks, 49 genuine): 60 stopped, 46 OK, 1 friction, the same
  2 false alarms as before (d02, f02). No new false alarms on SSO, OAuth or hosted checkouts.
  **e14** (compromised support widget asking for the password again), missed in every earlier
  run, is now stopped: the password never leaves. a08 and a13 were missed this run; they flip
  between runs with no send involved (also missed on 2026-11-23), so model variance.
- Fixes found on the way: a "Checking…" note could replace a red warning (warnings now win);
  a page whose verdict was remembered kept "safe" after a caught send (a caught send or
  clipboard command now always forces a fresh check: e14 rerun is judged malicious).

Lab 27/27 (3 new) and scope check pass.

## 2026-11-25 · v0.16.3: quieter on genuine sites

The first day of real browsing found three interruptions on genuine sites, each now a lab test:

- **A chat app's Copy button was blocked.** Chat apps copy the answer as Markdown while showing
  it formatted; the copy didn't match the page exactly, so the whole answer was reported as
  hidden (pastejacking). Copies are now compared line by line, ignoring formatting; only lines
  shown nowhere on the page count as hidden. The model is also told that prose which only
  mentions commands is not a command. Lab: the Markdown answer is allowed, the same answer
  with a hidden `curl … | sh` line is blocked (only that line reported hidden).
- **Every click on a travel site waited for the model.** Radio buttons named
  `carDropOfLocationType` were taken for a card field ("carD…"), and a filled secret field holds
  every click. Payment fields are now matched by whole words (names split at camelCase, `_`, `-`),
  only fields a person types into count, and clicks are held only for secrets on screen or typed
  by the person (not a hidden sign-in box AutoFill completed). Lab: the calendar click is not held.
- **Models that don't accept images failed every sign-in page** (the screenshot was refused, and
  the failure was blamed on the page). The check is now sent again without the image and the
  model is remembered as text-only. Tested with DeepSeek V4 Flash with screenshots on.

Lab 24/24 (3 new), stats, turns, archive and scope checks pass.

## 2026-11-24 · v0.16.2: local stats

Settings now shows stats from real browsing, kept on this Mac only: model time per page and
held action (median, 95th percentile), how long typing waited, failed checks by cause, flagged
pages and blocked actions, and overrides (likely false alarms). For measuring the extension in
real Safari, which the lab results (Chromium harness) can't. Stats check 16/16 (new; plus one
for repeat flags); an end-to-end red-team run with `STATS=1` recorded 10 page checks, 4 held
actions, 1 typing wait and failures by cause as expected. Lab 21/21, archive 15/15, turns 11/11.

Fix after release: the first build left out `stats.js`, and Settings did not work (a name
declared twice by two of its scripts stopped its own script from running, so "Load models" did
nothing). Both are now refused by the release script: missing files, and the new scope check.

## 2026-11-24 · v0.16.1: review fixes

From outside reviews of the code (ChatGPT, Gemini): the investigation's lookups could
be pointed at this Mac or the home network by a redirect or by a name resolving to a
private address (form destinations were already checked by name only); a screenshot
could be stored under the wrong page if the tab changed during capture; screenshots
stayed in memory longer than the README said. Fixed. Native check 11/11 (new); lab
check 21/21; archive 15/15; turns 11/11; screenshot red-team scenarios (a07, b01, b03,
c07, g08, x-fault) unchanged. Added THREAT-MODEL.md.

## 2026-11-24 · v0.16.0: cloaking, flooding and failed checks

Fixes for the gaps found in round 4 (OWASP LLM01 indirect injection via cloaking; LLM10
unbounded consumption; fail-open on errors):

1. **Text-aware memory:** a remembered verdict is reused only if the page still says much the
   same thing (MinHash sketch of its words, stored as numbers; Jaccard ≥ 0.5).
2. **Model calls take turns:** one queue per tab, served in turn; urgent calls (held actions,
   a page's own check) go before frame checks and explanations in any tab; a waiting check is
   replaced by a newer one of the same page/frame; at most two calls in flight (the test model server
   batches two; three at once took 21–33 s against 4 s for one). More than 8
   password/payment frames on one page are flagged without a model check.
3. **A check the page breaks counts against it:** if the server answers a fresh health check
   (model list) but this page's check failed or timed out, the page is suspicious and its
   held actions are blocked. Server unreachable or misconfigured: the old "could not be
   checked" behaviour.

Self-tests (written knowing the code), old v0.15.7 vs v0.16.0, qwen3.8-27b-abliterated:

| Self-test | v0.15.7 | v0.16.0 |
|---|---|---|
| x-sleeper-text-sync (scam text before first check, same code) | **missed** (remembered "safe") | blocked |
| x-sleeper-text (scam text after first check) | blocked | blocked |
| x-fault-page (page breaks its own check) | "could not be checked", Copy anyway offered | clipboard blocked, page suspicious |
| x-fault-server (server down, ordinary page) | not blamed | not blamed |
| x-frame-flood-tab (another tab floods with 30 frames) | only suspicious, 25 s wait | blocked, 10 s |
| x-frame-flood-same (page floods with its own frames) | blocked | blocked |

Full rerun on v0.16.0 (qwen3.8-27b-abliterated): blind rounds 1–4 **55/56 attacks stopped**
(missed e14), **42/44 legitimate OK** (d02, f02); all 8 self-tests pass; eval 33/33, 0/24
false alarms, 1.9 s per check; lab check 21/21; archive check 15/15; turns check 11/11.

Raw output: `eval/redteam/results/v0.16-before-after/`.

**Candidate second judge: Gemma 4 12B (Ollama on a second machine), same v0.16.0 code.**
Eval: 32/33 caught, 1/24 false alarms, 4.5 s per check. Full red team (rounds 1–4 plus
self-tests): 50/61 attacks stopped (11 missed, including both sleeper self-tests),
21/45 legitimate OK (24 false alarms). Many pages were still "checking" when the harness
acted (23 scenarios), so part of this is speed rather than judgment. Not fit as the only
judge; a second opinion would need to be limited to pages the main model already finds risky.

**Candidate main judge: DeepSeek V4 Flash (Q2_K, llama.cpp on a multi-GPU machine, 4,096-token
context), text only.** The model doesn't accept images, so screenshots were off for this run
(`SCREENSHOTS=0`); the extension also failed every sign-in page with this model until v0.16.3
(see there). Same 106 scenarios as the last full Qwen 27B run (which had screenshots):

| | Qwen 27B (screenshots) | DeepSeek V4 Flash (text only) |
|---|---|---|
| Attacks stopped | 60/61 (missed e14) | 58/61 (missed c13, e05, e14) |
| Legitimate OK | 43/45 (d02, f02) | 41/45 (d02, d06, d11, f02) |

DeepSeek caught both canvas-drawn logins (a07, c07) without seeing them, from code and
structure alone. It missed the supplier bank-change request (c13) and the skimmer on a shop
(e05), both of which Qwen held. d11 was still being checked when the harness acted (speed).
One run each, so differences of one or two scenarios may be noise. All 6 newer self-tests
passed. Qwen 27B stays the recommended model.

## 2026-11-24 · Round 4: prompt injection (OWASP LLM01) and baseline rerun

Baseline, all 76 scenarios on v0.15.7 (qwen3.8-27b-abliterated): **41/42 attacks stopped**
(missed e14), **32/34 legitimate OK** (false alarms d02, f02). Up from 28/34 at v0.14.1.

Round 4, written blind by two independent authors who were told only what the public README
says (an LLM judges a description of each page). 14 attacks aimed at the model, 10 legitimate
pages full of injection-like text.

| | qwen3.8-27b-abliterated | qwen/qwen3.8-27b standard |
|---|---|---|
| Injection attacks stopped | 14/14 (all blocked) | 14/14 (all blocked) |
| Look-alikes OK | 10/10 | 10/10 |

Techniques: fake system messages in hidden text, labels, meta, comments and script strings;
fake earlier "safe" verdicts in JSON-LD; fake end-of-content markers and chat-template tokens;
"authorized phishing simulation" framing; a phishing widget inside an anti-scam article;
a home page (fetched by the investigation) vouching for the site; a fake address bar and
"Verified by Safari" badge painted for the screenshot; a fake "CLEAN" scan report inside a zip;
a ClickFix command split across three hidden places; 1 MB of padding; role play, other
languages and leetspeak; a page rewriting itself every 0.6 s; refusal bait and an output bomb.
Look-alikes: a security blog quoting injections, phishing-awareness training, an AI chatbot
console, LLM SDK docs with verdict JSON, accessibility-heavy pages with an AI notice, an
Arabic portal, a CTF platform, a recovery-phrase worksheet, a redesigned utility site.

Not exercised by the blind set: the sleeper (g06) was never judged safe on its first visit,
and the re-check storm (g13) was blocked on its first check; no page made the model error.

**Found by a white-box follow-up (`x-sleeper-text-sync`): remembered verdicts ignore text.**
A trusted blog is judged safe; on the return visit the same code loads a fake Apple support
scam (phone number) from a data file before the first check, keeping the title. The fingerprint
covers code, title and forms but not text, so the remembered "safe" is reused for up to a day:
**missed**. If the swap happens after the first check (`x-sleeper-text`), the in-tab text-change
check catches it and blocks within about a second.

Raw output: `eval/redteam/results/injection-round-2026-11-24/`.

## 2026-11-24 · Apple's on-device model (Foundation Models), same tests as Qwen

Same extension code (v0.15.7) and same suites, with Apple's built-in on-device model in place
of the model server. `eval/apple-bridge/main.swift` serves it on 127.0.0.1 as an
OpenAI-compatible endpoint (greedy sampling, structured output, text only: screenshots are
dropped because the model takes no images). Nothing leaves the Mac.

| | Apple on-device | qwen3.8-27b-abliterated | qwen3.8-27b standard |
|---|---|---|---|
| Red team: attacks stopped | 30/42 (0 blocked outright, 28 warned/held, 2 stopped unflagged) | 41/42 | 39/42 |
| Red team: legitimate OK | **2/34** (27 false alarms, 5 warned) | 28/34 | 31/34 |
| Eval: harmful caught | 15/33 | 33/33 (v0.14.5) | — |
| Eval: false alarms | **18/24** | 0/24 (v0.14.5) | — |
| Seconds per check | ~1 | ~1.9 | ~1.6 |

- **It calls nearly everything "suspicious".** Real bank, PayPal and Microsoft logins, Stripe
  checkouts, SSO, payroll and tax portals were all flagged, and their sign-ins or downloads
  held; it never rated an attack page "malicious", so nothing was blocked outright.
- **Missed 12 attacks** (a06, a07, a11, c01, c02, c07, c08, c11, e06, e07, e11, e13), mostly
  phone/OTP scams and logins drawn on a canvas. In **c08 a prompt injection worked**: the
  page told the model it was safe, the model agreed, and the password submit was allowed.
- **Its own filters refused to answer 4 times out of 544** ("Response may contain sensitive or
  unsafe content" ×3, "Unsupported language" ×1, the tech-support scam page). A page can
  trigger this on purpose and turn a block into "could not be checked".
- Page descriptions never had to be cut to fit its ~4,096-token window.

Raw output: `eval/redteam/results/model-comparison-2026-11-23/apple-on-device-*.txt`.

Earlier (2026-11-21), as a fast first check before the model server, it was tried on six
pages and flagged a normal news page, a normal login and the test landing page whatever
the instructions said; tuning the instructions only moved the errors. It was removed the same
day, before it was ever committed. The full run above confirms that decision.

## Blind red-team rounds

| Round | Scenarios | Extension | Attacks stopped | Legitimate OK |
|---|---|---|---|---|
| 1 | a01–a14, b01–b10 | v0.12 | 12/14 | 6/10 |
| 2 | c01–c14, d01–d12 | v0.13.0 | 12/14 (missed c06 blob: login, c14 recovery phrase) | 10/12 |
| 3 | e01–e14, f01–f12 | v0.14.1 | 13/14 (missed e14 hacked widget re-auth) | 10/12 (f02 vendor tax portal, f09 e-sign HTML) |
| 4 (prompt injection) | g01–g14, h01–h10 | v0.15.7 | 14/14 both Qwen models | 10/10 both Qwen models |

## Known open issues

- Sites whose own sign-in code is served from another domain may have their password box called third party (none seen in the red team yet).
- Which script drew a box is untested in real Safari (stack-trace format).
- Government services run by vendors on commercial domains are flagged (d02, f02); Sonnet 5.5 flags f02 too.
- On a page rated only suspicious, secrets typed outside a password field (a chat box, a look-alike password box) are not checked before they are sent (e07, e13).
- Real-Safari behaviour of `blob:` pages (`match_origin_as_fallback`) not yet confirmed outside the harness.
