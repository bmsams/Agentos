# MCP Dashboard Host — LLD v1.1

Status: **partially implemented.** This is the design of record. Where the code
and this document disagree, the code wins and this document is the bug.
Per-finding status lives in [`findings.md`](./findings.md).

v1.1 is v1 plus the deltas the adversarial review produced (F1–F15), plus nine
corrections from re-reading the published MCP Apps spec and the shipped SDK
against that design (F16–F25). Several of the latter defeat mitigations the
review had already marked CONFIRMED-and-fixed, which is why they are called out
inline rather than filed as follow-up.

---

## 1. Scope

Desktop Electron app. Main process is the MCP host; the renderer is a dashboard
grid; widgets are sandboxed iframes. Targets the MCP Apps extension
`io.modelcontextprotocol/ui`.

**Non-goals in v1:** mobile, multi-user, remote dashboard sync, and the LLM
command bar — though F18 means the command bar's binding constraints are
enforced *now*, not deferred with it.

### The one thing that makes this design unusual

Chat hosts render a view *after* a tool result exists. A dashboard needs views
to render on mount, before the user has invoked anything. Everything awkward in
this design descends from that inversion, and F5 is the open question of whether
real servers tolerate it.

---

## 2. Topology

```
┌──────────────────── Electron main — the authority ────────────────────┐
│  SessionManager ──1:1──> McpSession[n]      Store (node:sqlite, WAL)  │
│  WidgetRegistry   Scheduler   BridgePolicy   SecretVault (keychain)   │
│  AuditLog         ProtocolHandler app://                              │
└───────────▲───────────────────────────────────────────▲──────────────┘
      typed IPC + mount token              app://widget/{hash} + CSP headers
┌───────────┴──────────── Renderer — carries data, never decides ───────┴──────┐
│  GridShell   ConsentUI   HealthChrome   AuditViewer   ContextInbox           │
│   └─ WidgetFrame[n]: <iframe sandbox="allow-scripts">  + AppBridge           │
└──────────────────────────────────────────────────────────────────────────────┘
```

**Renderer config (enforced, not documented):** `sandbox:true`,
`contextIsolation:true`, `nodeIntegration:false`. Checked from both sides at
boot — main asserts what it requested, the preload reports what it actually got
— and widget frames refuse to exist until both pass (F11).

### Why the bridge lives in the renderer

The SDK's `PostMessageTransport` needs `iframe.contentWindow`, which only the
renderer has. This contradicts LLD v1's "renderer out of the data path", so the
rule was restated rather than abandoned: **the renderer carries data but is
never the authority.** Every gated operation crosses typed IPC with a
main-minted mount token; main resolves the token to (widgetId, sessionId,
grants) and re-checks. The renderer cannot name a widget it was not given.

`AppBridge` auto-proxies `tools/call` to its MCP client, so an ungated instance
silently defeats invariant 3. It must be constructed with a gated client, never
the raw one.

---

## 3. Data model

Schema in [`src/main/store/schema.ts`](../../src/main/store/schema.ts). Two
structural choices carry security weight:

**`widget_html` is content-addressed.** The primary key is the sha256 of the
value, so "update the bytes at this hash" is not an expressible operation. An
earlier revision kept the blob on `widget_descriptors` and updated it on
rediscovery — which meant a republished document kept the approved hash's URL
working while serving the *new* bytes. The approval check passed and the user
got the swap. Content addressing removes the possibility instead of guarding
against it (F2).

**Approvals are their own table.** "What the server declares" and "what the user
agreed to" are separate rows, so a discovery pass cannot overwrite the approval
it is meant to be compared against (F2, F9).

Secrets — HMAC key, cache key, OAuth tokens — are keychain-only and never in
SQLite (F8).

---

## 4. Security model

### The `app://` scheme

Widget documents are served from a custom scheme with **real CSP response
headers**. A `<meta http-equiv>` policy cannot express several directives we
need and applies only after parsing begins (F1). `bypassCSP` is never set.

Serving joins approval → descriptor → bytes, addressed by the *approved* hash.
Unapproved bytes have no URL at all.

### CSP synthesis — the two gates

`_meta.ui.csp.*Domains` are strings chosen by the server author, destined for a
response header. That is Electron advisory GHSA-4p4r-m79c-wq3v (F16, Critical),
and it matters beyond its own blast radius because F1's fix and F2's fix both
reduce to *the header says so*.

1. **Parse and rebuild.** Every declared source is decomposed and a canonical
   string is emitted from the components. No server string is ever interpolated.
   Rejections are surfaced in consent rather than silently dropped.
2. **Re-assert at emit.** `cspBuild` re-checks canonicality, and the stored
   approved policy is re-validated on every request — storage is not a trust
   boundary.

The emitted template is a **superset of the spec's default**, because
`form-action`, `base-uri` and `object-src` do not fall back to `default-src`
and the spec's default omits all three (F17). Without `form-action 'none'`, a
widget under `default-src 'none'; connect-src 'none'` still exfiltrates by
auto-submitting a form.

`'self'` is inert: the sandbox gives the document an opaque origin, so inline
script runs on `'unsafe-inline'` alone and nonce hardening is unavailable
without `allow-same-origin`, which we never grant (F24, accepted residual).

### Bridge policy

Method allowlist in [`src/main/bridge/policy.ts`](../../src/main/bridge/policy.ts).
`resources/subscribe` is **not** on it — it is not an app→host method (F21), so
subscriptions are host-side, which also makes F13's ref-counting natural.

| Method | Grant | Control |
|---|---|---|
| `tools/call` | per tool | own server ∧ granted ∧ app-visible. `readOnlyHint` is never consulted (F3) |
| `resources/read` | — | scoped to the widget's own session |
| `ui/open-link` | `openLinks` | https only, no credentials, length-capped, confirmed against the **resolved** URL (F20) |
| `ui/download-file` | `downloadFile` | inline content only; `ResourceLink` refused — the host would perform that fetch outside every CSP (F25) |
| `ui/message` | `message` | host-rendered inbox, text nodes, provenance-tagged (F18) |
| `ui/update-model-context` | `updateModelContext` | quarantined, never auto-promoted, never crosses a server boundary (F18) |
| `ui/request-display-mode` | `displayMode` | non-overlayable host banner; security dialogs queue rather than race (F19) |
| `notifications/message` | `logging` | counts against the rate budget, size-capped |

Grants map onto `McpUiHostCapabilities`, so a withheld capability is never
advertised in the handshake, not merely refused at call time.

**On content filtering:** the model-context path deliberately does *not* filter
for injection. Filters on natural language do not hold, and a filter that
almost works is worse than none because it invites reliance. The control is that
nothing reaches a model without a person putting it there.

---

## 5. Scheduler

```
UNMOUNTED → HANDSHAKE → LIVE(subscribe|apppoll|hostpoll|manual)
HANDSHAKE --timeout 5s--> DEGRADED(manual)     # cold-mount fallback (F5)
LIVE --error--> BACKOFF(expo, max 5m, jitter) --ok--> LIVE
window hidden → SUSPENDED     server down → STALE (badge + timestamp)
```

`hostpoll` is opt-in per tool, 60s floor, per-server daily budget in chrome
(F14). Subscriptions are ref-counted by `(serverId, resourceUri)` (F13). Size
comes from `ui/notifications/size-changed`, clamped and rate-limited — there is
no `sizeHint` field (F22).

---

## 6. The open question

**F5 is unmeasured and gates the rest of the scheduler work.** Cold mount
synthesizes `ui/notifications/tool-input` and `ui/notifications/tool-result`
from `result_cache` at handshake. Whether published servers tolerate that is
empirical, and the exit criterion (≥70% render usefully, else the generic
schema widget becomes the primary surface) is recorded in `findings.md` with the
measurement still blank. It should not be filled in by impression.

---

## 7. Build order

| Phase | Contents | State |
|---|---|---|
| P0 | Scaffold, two-sided hardening check, CI gates | done |
| P1 | Store, vault, SessionManager, F7 integrity gate | done |
| P2 | CSP core, `app://` handler | done; registry + F5 measurement outstanding |
| P3 | Bridge policy | policy done; SDK wiring outstanding |
| P4 | Consent UI, pinning tuple | not started |
| P5 | Scheduler ladder, encrypted cache | not started, gated on F5 |
| P6 | Fallback ladder, intent links, audit viewer | not started |
