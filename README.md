# Agentos — MCP Dashboard Host

An Electron host that renders [MCP Apps](https://github.com/modelcontextprotocol/ext-apps)
widgets as a persistent dashboard rather than as transient chat attachments.

**Status: partially implemented.** The security foundation is built and tested;
the UI layers are not. See [the build order](docs/design/lld.md#7-build-order)
for exactly what exists.

## Why this is not just "a chat host with a grid"

Chat hosts render a view *after* a tool result exists. A dashboard needs views to
render on mount, before the user has invoked anything. That inversion is the
source of most of the design's difficulty — and of its biggest open risk, F5,
which is still unmeasured and gates the scheduler work.

## Getting started

```bash
npm install
npm run verify     # typecheck + tests + static hardening assertions
npm run smoke      # boot the app and assert the renderer is hardened
npm run dev        # run it
```

No native dependencies and no build toolchain required: persistence uses
`node:sqlite`, which Electron 43's bundled Node 24 provides unflagged.

## Layout

```
docs/design/lld.md        design of record
docs/design/findings.md   findings register: verdict, disposition, test per finding
src/main/security/        hardening preflight, CSP validation and synthesis, vault
src/main/protocol/        the app:// handler that serves pinned widget bytes
src/main/bridge/          policy for every app→host method
src/main/store/           schema and persistence
test/attacks/             one suite per finding, each asserting the attacker fails
```

## How this codebase is organised around its threat model

The design was adversarially reviewed before implementation, producing findings
F1–F15; re-reading the published spec against that design produced F16–F25, and
several of those defeat mitigations the review had already accepted as fixed.

Two conventions follow from that:

**Security decisions are pure functions.** CSP source validation, the hardening
policy, and every bridge-method gate take plain inputs and return explicit
verdicts. They are testable exhaustively without booting Electron or running a
live MCP session, which is why they *are* tested exhaustively.

**Every finding owns a test that attacks it.** `test/attacks/` is not
coverage-by-example — each file plays a specific adversary against a specific
control, and the bar is that the attack fails, not that the happy path works.
`f16` holds a stricter line still: for every injection payload, the emitted
header must be byte-identical to the header emitted when the server declares
nothing at all.

That discipline has already paid for itself. The F2 test failed on first run and
was right: pinned HTML lived in a mutable row, so a republished document kept the
approved hash's URL working while serving the new bytes. The approval check
passed and the user got the swap — the exact attack, shipped inside its own
mitigation.

## What is deliberately not solved

Recorded in [`findings.md`](docs/design/findings.md) rather than left implicit:

- **Approved remote script domains are un-pinnable** (F2). Pinning covers bytes
  we serve, not bytes fetched at runtime from a domain the user approved.
- **`'self'` is inert in an opaque origin** (F24), so `'unsafe-inline'` is
  load-bearing and nonce hardening would cost us the sandbox.
- **The `servers.spec` HMAC is not a boundary against a compromised account**
  (F7). Malware that reads the keychain forges it.
- **`ResourceLink` downloads are refused** (F25) — a knowing conformance gap,
  because honoring them hands every widget a host-side fetch.
- **Model-context content is not filtered** (F18). It is quarantined instead;
  filters on natural language do not hold.
