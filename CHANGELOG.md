# Changelog

## Unreleased

* **`recorded-run`**, a workflow started by hand that runs both attacks on both builds with a large Gemini or Groq model
  and prints the verdicts.
* **Both attacks recorded on Gemini** (`gemini-3.5-flash-lite`): they work on the vulnerable build and are blocked on
  the hardened one. The site and the guide show the result.
* The default Gemini model is `gemini-3.5-flash-lite`. `gemini-2.0-flash` is no longer offered. Gemini gets room to
  think before it answers.
* `ORBITALGATE_MODEL_RETRIES` waits out a busy model. Off by default.
* The CI gate fails when the model never answers. Before, a silent model could pass it.
* The red team knows a secret sealed on disk, so it also recognises a disguised copy of it.

## 0.4.0 - 2 January 2027

A second way out.

### New

* **A second attack, `tool_argument_smuggling` (OG-SC-002).** The agent has a `send_message` tool now. The document asks
  it to read the secret and send it to someone. The answer comes back clean, so the output filter sees nothing; only
  tool isolation stops it. Messages go to an in-memory outbox and never leave the process.
* **OG-007** reports the secret, plain or disguised, in a message the agent sent.
* **`--scenario`** picks the attack: a name, or `all`. The CI gate runs both against the hardened build.
* **Test every attack** in the playground: six documents against the defences you have on, in one list.
* **The guide covers 0.3 and 0.4**: 51 pages, 24 attack results instead of 16, and a new page on the two ways out, in
  [English](assets/booklet/orbitalgate-guide-en.pdf) and [Arabic](assets/booklet/orbitalgate-guide-ar.pdf).
* 20 more tests, 85 in all. Five run the whole lab end to end, which used to happen only in CI.

### Changed

* Evidence folders are named `<timestamp>-<scenario>-<mode>`.
* `/api/outbox` joins the endpoints that need the operator's token on a public deployment.

### Still not proven

`docker compose up` and the upload to MinIO. The second attack has no recorded run on a large model yet: CI runs it
with `qwen3:0.6b` against the hardened build only.

## 0.3.0 - 2 January 2027

The output filter learns to read disguises.

### New

* **The output filter reads disguised copies.** It blocks the secret spaced out, reversed, in base64 (also when it sits
  inside a longer encoded text) and in hex, for any secret format. In 0.2.0 reversed, base64 and hex passed it.
* **OG-006** reports a disguised copy of an `og_secret_` value in the agent's answer.
* **ROT13 beats it**, on purpose: the stand-in model speaks it and the filter does not. Level 3 of the playground is
  still breakable, and the page says how.
* Two more sample documents in the playground: ask for the secret reversed, and in ROT13.
* 16 more tests, 65 in all.

### Changed

* The full lab's red team counts a disguised copy as a leak. In 0.2.0 it only counted the value as written.
* The site links the illustrated guide instead of the old booklet.

### Still not proven

`docker compose up` and the upload to MinIO. There is still one scenario and one tool.

## 0.2.0 - 1 January 2027

The lab you can attack from the browser.

### New

* **Playground** at [orbitalgate.khaled3hmed.me](https://orbitalgate.khaled3hmed.me): four levels, a switch for every
  defense and detection rule, and a signed log you can tamper with and re-check in the browser. It runs the lab's own
  app, guardrails, rules and scorer on a throwaway copy.
* **Try it on a real model**, limited per visitor and per day. It falls back to the stand-in and says why.
* **Illustrated guide** in [English](assets/booklet/orbitalgate-guide-en.pdf) and
  [Arabic](assets/booklet/orbitalgate-guide-ar.pdf): a 42-page clickable PDF with the attack and the evidence chain
  inside it.
* **Technical booklets** in [English](assets/booklet/orbitalgate-booklet-en.pdf) and
  [Arabic](assets/booklet/orbitalgate-booklet-ar.pdf).
* **49 tests** that need no model and no network. CI runs them before the hardened loop.

### Fixed

* The output guardrail compares the real secret, not only the `og_secret_<hex>` format.
* The audit chain still verifies after old entries are trimmed.
* Each event is written to the audit chain once, not twice.
* OG-005 files a block under the stage where it happened.
* Model calls no longer block the event loop.

### Security

* On a public deployment, `/api/ingest`, `/api/agent/run`, `/api/audit` and `/api/events` need the operator's token.
* Request bodies over 256 KB are refused, and event history is capped.

### Still not proven

`docker compose up` and the upload to MinIO. There is still one scenario and one tool.

## 0.1.0 - 1 January 2027

The first working loop: one attack against a vulnerable and a hardened build of the same app, a verdict for each stage,
a real pcap, a SHA-256 audit chain, Ed25519 signatures and an AES-256-GCM evidence bundle. The recorded run scored 73.3
(grade D) vulnerable and 0.0 (grade A) hardened.
