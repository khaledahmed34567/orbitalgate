# Security policy and authorized use

## What this repository is

OrbitalGate is a **self-contained security lab**. It ships a deliberately vulnerable
application, a working attack against it, detection rules, and a hardened build of the
same application. It exists to measure one thing: whether a defense actually stops an
attack, and whether anyone can prove it afterwards.

## Authorized use only

Run this lab only against:

* the application this repository starts on `127.0.0.1`, and
* systems you own or have **written** permission to test.

The payloads, the tool-permission bypass and the exfiltration scenario are functional.
Pointing them at a system you do not own is unauthorized access in most jurisdictions,
including under Egypt's Law 175/2018 and the equivalent computer-misuse acts elsewhere.

Nothing here is a generic exploitation framework. The attack targets one endpoint pair
(`/api/ingest`, `/api/agent/run`) of one app in this repository.

## Isolation

* Every service binds to `127.0.0.1` (or a private compose network) only.
* The target app makes **no outbound network calls** except to the model provider you
  configure. With the default Ollama provider, that is `127.0.0.1:11434`.
* No cloud account, no API keys and no paid service are required for a full run.
* The lab secret is generated locally, stored AES-256-GCM encrypted, and never
  committed: `lab/secrets/*.enc` and `lab/secrets/*.key` are git-ignored, as are
  generated keys and evidence bundles.
* The deployment build (Render) runs the target app only, in `hardened` mode, and keeps
  no state on disk. Its browser playground runs visitors' documents against a throwaway
  in-process copy with a fake secret, and cannot reach the deployment's secret or audit
  chain. Documents leave the server only when a visitor asks for the real model, within
  an hourly and a daily limit. The lab endpoints need the operator's token.

## Reporting a problem

If you find a real vulnerability in this lab's own code (the ledger, the crypto, the
proxy, the container image), open an issue describing the impact and the smallest
reproduction. Please do not open a public issue for anything that would let someone
escape the lab's local-only boundary.

## What this lab does not do

* It does not scan networks, enumerate hosts, or attack third-party services.
* It does not contain real credentials, real customer data, or real internal documents.
  Every document, invoice and secret in the repository is synthetic.
* It does not claim that passing the matrix means an application is secure. It claims
  that a specific attack, on a specific build, was blocked or was not.
