# Findings register

One row per finding, with the verdict, what we did about it, and the test that
keeps it fixed. A finding without a regression test is a finding we are only
claiming to have fixed.

**Evidence classes.** `[spec]` = MCP Apps extension spec (`io.modelcontextprotocol/ui`,
ext-apps `specification/2026-01-26`) or the published SDK types. `[platform]` =
documented web/Electron behavior. `[analysis]` = reasoned, not externally
verifiable at design stage — these carry an implementation-time regression check
instead of a citation.

**Status values.** `fixed` = control implemented and tested. `partial` = control
implemented, coverage incomplete (what is missing is stated). `pending` = accepted,
not yet built. `accepted-residual` = we are not fixing this, and the reason is
recorded.

---

## Origin of the numbering

F1–F15 come from the original adversarial review of LLD v1. F16–F25 were found
by re-reading the published spec and the shipped SDK types against that design;
several of them defeat mitigations the original review had already marked
CONFIRMED-and-fixed, which is the reason this register exists as code-adjacent
documentation rather than a one-time review artifact.

Two clarifications on numbering, so references do not dangle:

- Unbounded `notifications/message` from a view is **not** a separate finding.
  It is a variant of F10 (flood) and F12 (log growth) and is dispositioned under
  those two.
- F25 is `ui/download-file`, which is absent from the frozen 2026-01-26 spec text
  but present in the shipped SDK (`DOWNLOAD_FILE_METHOD`).

---

## Register

| ID | Finding | Class | Verdict | Status | Regression test |
|----|---------|-------|---------|--------|-----------------|
| F1 | `srcdoc` + `<meta>` CSP cannot enforce network policy | `[platform]` | CONFIRMED | **fixed (live)** | `e2e/harness` — real iframe, real violation report |
| F2 | Hash pinning is defeated by an approved remote script domain | `[spec]` | CONFIRMED | **fixed** (residual stated) | `f2-pin-tuple` (20 tests) |
| F3 | Autopoll keyed on `readOnlyHint` lets a server schedule destructive calls | `[spec]` | CONFIRMED | partial | gate is hint-free + tested; autopoll grant pending P5 |
| F4 | Replayed cache presents stale data as live; persists secrets to disk | `[analysis]` | CONFIRMED | pending | `f4-cache-staleness` |
| F5 | Cold-mounting spec-written apps breaks their init assumptions | `[analysis]` | CONCEDE-UNVERIFIED | pending | measurement gate, not a test — see below |
| F6 | `ui/intent` is a confused deputy | `[analysis]` | CONFIRMED-VARIANT | pending | `f6-intent-provenance` |
| F7 | `servers.spec` stdio entry is persistent arbitrary code execution | `[analysis]` | CONFIRMED (Crit) | **fixed** | `f7-spec-tamper` (17 tests) |
| F8 | Tokens and audit params readable by any same-user process | `[analysis]` | CONFIRMED | **fixed** | `f8-audit-redaction` (17 tests) |
| F9 | `tools/list_changed` swaps schemas under a consented widget (TOCTOU) | `[spec]` | CONFIRMED | **fixed** | `f9-f23-consent` + re-consent diff in the sheet |
| F10 | Notification flood DoSes the host | `[analysis]` | CONFIRMED-VARIANT | pending | `f10-transport-flood` |
| F11 | Electron misconfig collapses the sandbox story | `[platform]` | CONCEDE-UNVERIFIED → **enforced** | **fixed** | `f11-sandbox-preflight` (17 tests) |
| F12 | Audit log grows unbounded; viewer is an injection sink | `[analysis]` | CONFIRMED | pending | `f12-audit-ring`, `f12-viewer-text-only` |
| F13 | Duplicate subscriptions when one widget is on two dashboards | `[analysis]` | CONFIRMED | pending | `f13-subscription-refcount` |
| F14 | Host-synthesized calls burn server quota against author intent | — | DEFER | pending | budget chrome, not a test |
| F15 | Command bar creates a cross-server lethal trifecta | `[analysis]` | CONFIRMED (deferred) | superseded by F18 | see F18 |
| **F16** | **CSP header injection via server-declared domains** | `[spec]`+`[platform]` | **CONFIRMED (Crit)** | **fixed** | `f16-csp-header-injection` (41 tests) |
| **F17** | **`form-action`/`base-uri` do not fall back to `default-src`** | `[platform]` | **CONFIRMED (High)** | **fixed (live)** | `f17-csp-fallback-gaps` + `e2e/harness` |
| **F18** | **`ui/message` + `ui/update-model-context` are model-context writes** | `[spec]` | **CONFIRMED (High)** | partial | policy fixed + tested; store wiring pending |
| **F19** | **`ui/request-display-mode` enables host-chrome spoofing** | `[spec]` | **CONFIRMED (Med-High)** | **fixed** | policy tests + host banner + queued dialogs |
| **F20** | **`ui/open-link` exfiltrates via URL query parameters** | `[spec]` | **CONFIRMED (Med)** | **fixed** | policy + live gate + host confirm dialog |
| **F21** | **`resources/subscribe` is not an app→host method** | `[spec]` | **CONFIRMED (Med)** | **fixed (live)** | policy tests + `e2e/harness` |
| **F22** | **`sizeHint` does not exist; size arrives as a notification** | `[spec]` | **CONFIRMED (Low-Med)** | partial | type corrected; `f22-size-clamp` pending |
| **F23** | **`permissions` is a typed camera/mic/geo/clipboard set** | `[spec]` | **CONFIRMED (Med)** | **fixed** | `f9-f23-consent` + red-flagged consent section |
| **F24** | **CSP `'self'` is inert in an opaque origin** | `[platform]` | **CONFIRMED (Low)** | **accepted-residual** | documented in `cspBuild.ts` |
| **F25** | **`ui/download-file` fetches host-side, outside the iframe CSP** | `[spec]` | **CONFIRMED (High)** | **fixed** (links refused) | in `f18-f25-bridge-policy` |
| **F26** | **A host cannot detect UI support from server capabilities** | `[spec]` | **CONFIRMED (Low)** | **fixed** | `e2e/harness` asserts discovery, not capability |
| **F27** | **`csp` and `permissions` live on the resource, not the tool** | `[spec]` | **CONFIRMED (Med)** | **fixed** | `widgetRegistry` reads resource `_meta` |
| **F28** | **Attaching the host bridge on iframe `load` loses the handshake** | `[platform]` | **CONFIRMED (High)** | **fixed** | `e2e/harness` — `ui/initialize` completes |
| **F29** | **A widget can be mounted without an approval row** | `[analysis]` | **CONFIRMED (High)** | **fixed** | `f28-mount-requires-approval` (14 tests) |
| **F30** | **A tampered consent sheet could grant what was never offered** | `[analysis]` | **CONFIRMED (Med)** | **fixed** | `e2e/harness` — selections intersected in main |
| **F31** | **No UI path existed to add a server — the app was unusable** | `[analysis]` | **CONFIRMED (High)** | **fixed** | `e2e/harness` — cold launch driven through the form |
| **F32** | **Requiring https rejected every official example server (all http://localhost)** | `[analysis]` | **CONFIRMED (Med)** | **fixed** | loopback exception in `servers:add` |

---

## Notes on the ones that need more than a table row

### F5 — the cold-mount gate (unresolved by design)

This is the biggest *product* risk and it cannot be settled by reasoning. The
dashboard inverts the MCP Apps lifecycle: chat hosts render a view *after* a tool
result exists, and we need views to render on mount, before the user has invoked
anything. Cold mount works by synthesizing `ui/notifications/tool-input` and
`ui/notifications/tool-result` from `result_cache` at handshake time.

Whether real published servers tolerate that is an empirical question.

**Gate:** measure against a sample of public MCP Apps servers at the end of P2.
- **≥70% render usefully from a cached-result init** → proceed; the scheduler
  ladder is the primary surface.
- **<70%** → the generic schema-derived widget becomes the primary surface and
  the scheduler ladder is descoped.

Record the measured number here before P5 begins. Do not proceed on impression.

**Mechanism: verified.** A fixture view built on the real ext-apps `App` class
receives the synthesized `tool-input`/`tool-result` pair at handshake and renders
from it (`e2e/harness`, check "F5: the synthesized cold-mount result reached the
view"). So the lifecycle inversion is mechanically sound — this was the part that
could have been fatal to the whole design.

**Ecosystem: still unmeasured.** Whether *published* servers' views tolerate it
is a separate question, and the one the ≥70% gate is about. See the sampling
note below.

**Measured against published servers: started, N still too small for the gate.**

| Server | Widget | Handshake | Baseline px | Cold-mount px | Verdict |
|---|---|---|---|---|---|
| `@modelcontextprotocol/server-basic-react` | `get-time` | ✅ | 669 | 427 | **useful** (renders-regardless) |

Plus the four controlled init patterns in `fixtures/patterns`:

| Pattern | Verdict | Note |
|---|---|---|
| `handler-before-connect` | **useful** (uses-cached-result) | 178 → 578px. The SDK's documented shape. |
| `handler-after-connect` | **useful** (uses-cached-result) | 254 → 578px. Works *because* the host sends after `initialized`. |
| `render-on-connect` | **useful** (renders-regardless) | Draws from its own state; the result changes nothing. |
| `never-reads-result` | empty/error | Negative control — correctly not credited. |

**Gate: not evaluated.** One published server is not a sample. The tooling now
works end to end against real servers, and the signal is positive, but a
percentage over N=1 would be the same mistake in a friendlier direction.

### F5 — the metric measured the wrong thing, twice

Two corrections, both caught by data rather than review:

**First**, an absolute height threshold scored the negative control — a view that
renders nothing on purpose — as "useful" at 178px, because a document's own
chrome clears any fixed bar. Replaced with a differential: mount with and
without a replayed result, judge on the change.

**Second**, and less obvious: the differential answers *"did the cached result
change what was drawn"*, while the gate asks *"does a widget render usefully
when cold-mounted"*. Those diverge for any widget that renders from its own
state. `server-basic-react` connects and renders at 669px with no cached result
and 427px with one — plainly working, and the differential called it a failure.

The verdict is now "handshake completed and content was drawn", with the
differential kept as a *sub-classification* (`uses-cached-result` vs
`renders-regardless`) rather than a pass/fail. Both are successes for a
dashboard; the distinction only says why the widget rendered.

The pattern in both mistakes is the same: a proxy that was easy to measure
quietly replaced the question that was actually asked. The negative control
caught the first. A real server caught the second. Neither would have been
caught by reading the code.

### F5 — the instrument's earlier state, kept for the record

`scripts/compare-f5.mjs` + `test/e2e/measure-f5.ts` point the real host at any
stdio MCP Apps server, discover its widgets, approve and mount each one, and
compare reported height with and without a replayed cached result. The
differential design is deliberate: an absolute height threshold does not work,
and the first attempt proved it by scoring the negative control — a view that
renders nothing on purpose — as "useful" at 178px, because a document's own
chrome clears any fixed bar.

**The instrument is not yet trustworthy, so no percentage is recorded.** Against
the four-pattern corpus it produced baselines *higher* than the cold-mount runs
(`handler_before_connect`: 692 baseline vs 578 with) and figures that moved
between runs. Since the e2e independently shows that same pattern receiving and
rendering the replayed result, a reading of "0% useful" is an artifact of the
proxy metric, not a fact about cold mount.

The likely cause is that all widgets are mounted into one window, so each
iframe's `max-content` height depends on a grid width that reflows as siblings
mount, and the host's 100 ms size rate-limit (F22) can capture an intermediate
value. What would fix it: mount one widget per fixed-size window, wait for the
reported height to settle rather than sampling once, or have corpus views report
through a granted tool the way `fixtures/widget/view.ts` does — which is exactly
why that fixture reports that way and does not rely on height at all.

Recording this rather than publishing the number is the point. A percentage over
a corpus of four, produced by an instrument that contradicts a direct
measurement, would look like evidence and function as noise.

### F5 — sampling: RETRACTED, and why the error is the interesting part

**An earlier revision of this section claimed the measurement population was
"approximately zero" — that no runnable, credential-free MCP Apps servers
existed, and so the ≥70% gate could not be evaluated. That was wrong.**

It was based on three npm queries — `mcp-apps`, `mcp apps ui`,
`modelcontextprotocol ui` — which surface frameworks, view-side bridges and
credentialed services. The query that finds servers is `mcp app widget`.

There are **19 official example servers** published under
`@modelcontextprotocol/`, all at 1.7.5 — the same version as the SDK this host
builds against, by the same authors as the spec:

| Group | Packages |
|---|---|
| Framework basics | `server-basic-{react,preact,vue,svelte,solid,vanillajs}` |
| SDK capability tester | `server-debug` |
| Self-contained visual | `server-threejs`, `server-shadertoy`, `server-video-resource` |
| Analytics demos | `server-{budget-allocator,cohort-heatmap,customer-segmentation,scenario-modeler}` |
| Local data | `server-system-monitor`, `server-pdf` |
| Network-dependent | `server-map`, `server-wiki-explorer` |
| Excluded by design | `server-transcript` — needs a microphone, which this host withholds (F23) |

Every one ships a `bin` and depends on `@modelcontextprotocol/ext-apps`.
Measuring against these is close to measuring against the reference
implementation of the spec.

#### Why this failure mode is worth recording

The wrong conclusion was **self-sealing**. "No population exists" retires the
gate, and nothing later contradicts it, because nobody re-runs a search that
already came back empty. Unlike a wrong number — which the next measurement
corrects — a wrong *absence* removes the thing that would have caught it.

It also **looked like diligence**. It shipped with a table of eight excluded
candidates, each with a stated reason. The presentation was more rigorous than
the evidence, which is precisely what made it convincing.

The generalizable check: when a search returns nothing and the conclusion drawn
is "therefore nothing exists", the search terms deserve at least as much scrutiny
as the result. A negative finding should record *what was searched*, so the next
reader can see the query rather than only the verdict — which is why the failed
queries are named above.


### F16 — why this one is Critical

`_meta.ui.csp.*Domains` are strings chosen by the server author. They were
destined for a `Content-Security-Policy` response header. That is precisely the
shape of Electron advisory GHSA-4p4r-m79c-wq3v (header injection in custom
protocol handlers).

It matters more than its own blast radius because F1's fix ("serve real CSP
headers from an `app://` handler") and F2's fix ("pin the approved CSP") both
reduce to *the header says so*. An attacker who can edit the header defeats both
without touching either mechanism.

Control: `src/main/security/cspDomain.ts` parses each declared source into
components and rebuilds a canonical string. No server-supplied string is ever
interpolated. `cspBuild.ts` re-asserts canonicality at emit time, so the
guarantee survives a future loosening of the parser.

The test bar is stricter than "the attack is neutralized": for every payload, the
emitted header must be **byte-identical** to the header emitted when the server
declares nothing at all.

### F11 — what the smoke test does and does not prove

`npm run smoke` boots the real app and asserts the renderer reports
`sandboxed: true, contextIsolated: true, nodeReachable: false`, and that the
latch consequently allows widget frames. That covers the two things the review
actually complained about: a config that drifts, and a check that never runs.

It does **not** prove Chromium's OS-level sandbox is active. CI and this
development container run as root, where Electron requires `--no-sandbox` to
start at all — which disables the browser-process sandbox while leaving the
renderer's `webPreferences.sandbox` flag (and therefore `process.sandboxed`)
true. The two are different mechanisms and only the second is under test here.

Verifying the OS sandbox needs a non-root runner. Until that exists, treat the
OS-sandbox layer as unverified rather than assuming the green check covers it.

### F24 — accepted residual, stated plainly

A widget iframe carries `sandbox="allow-scripts"` and never `allow-same-origin`,
so its origin is opaque and CSP `'self'` matches nothing. The spec's default
`script-src 'self' 'unsafe-inline'` therefore runs entirely on `'unsafe-inline'`.

Consequence: widget HTML must be fully self-contained, and nonce/hash hardening
is unavailable to us. Buying it would mean granting `allow-same-origin`, which
would give the widget a real origin and defeat the containment the sandbox
exists to provide. We keep the opaque origin and accept inline script.

### F7 — the honest limit

The `servers.spec` HMAC raises the cost of installing an implant by editing the
database directly. It is not a boundary against a fully compromised user account:
malware that can read the OS keychain can forge the MAC. Stated so the control is
not mistaken for a guarantee.

### F15 → F18

The original review deferred the lethal-trifecta surface on the grounds that it
opens with the command bar. That was wrong in one respect: `ui/message` and
`ui/update-model-context` are app→host methods in the shipped protocol, so the
model-context *write* path exists as soon as those methods are honored — which
this build does, behind grants. F15's binding constraints are therefore v1
requirements, tracked under F18.

### F25 — a deliberate conformance gap

`ui/download-file` accepts both embedded resources and `ResourceLink`s, and for
a link the *host* performs the fetch. That fetch happens in the main process,
outside the iframe entirely, so it is subject to no CSP at all — it bypasses
F1, F16 and F17 together — and it reaches whatever the host's network position
can reach, which is a plain SSRF primitive handed to every widget.

v1 accepts inline content only and refuses links outright. This is a knowing
departure from the protocol, taken because the alternative is granting each
widget a host-side fetch. If link downloads are needed later, they need their
own design: an allowlist derived from the widget's approved `connectDomains`,
private-range blocking, and a size cap — not a call to `fetch`.

### F26 — capability negotiation runs client to server, not both ways

The host advertises `io.modelcontextprotocol/ui` with its supported `mimeTypes`
in `initialize`; the server reads that with `getUiCapability` and decides whether
to register UI-enabled tools. Nothing requires the server to echo the extension
back, and the SDK's own `McpServer` does not.

So `session.supportsUi` — read from the server's capabilities — is `false` even
for a conforming widget-bearing server. The e2e harness caught this by asserting
it and failing. Gating anything on it would have hidden every widget on every
spec-compliant server, while looking like a correct capability check.

The only sound signal is discovery: does any tool declare a `ui://` resource.
`supportsUi` is retained as informational and documented as un-gateable.

### F27 — UI metadata is split across two objects

`_meta.ui.resourceUri` and `_meta.ui.visibility` are **tool** metadata.
`_meta.ui.csp`, `permissions` and `prefersBorder` are **resource** metadata.

The first implementation read all of them off the tool. The failure mode is
quiet and bad: every widget gets an empty CSP declaration, so the host synthesizes
its restrictive default, the widget still renders, and the mistake presents as
"no server in the wild declares CSP domains" rather than as a bug. Discovery now
reads resource metadata from the `resources/read` result, preferring the content
entry's `_meta` and falling back to the result-level one.

### F17 — which layer actually blocks the form

The e2e run showed no `form-action` violation report, because a sandboxed frame
without `allow-forms` has its submission refused by the **sandbox**, before
`form-action` is consulted — and a sandbox refusal is logged, not reported.

Both locks are real and both are present: the header carries `form-action 'none'`
(asserted against the policy the engine echoes back in its report), and the
sandbox directive carries no `allow-forms`. The test observes the console for the
sandbox refusal and separately asserts the header, so removing either lock fails
a check. Worth recording because "no violation report arrived" reads like the
control is missing when it means the opposite.

### F28 — the host must be listening before the widget loads

The first end-to-end run showed the widget posting `ui/initialize` and nothing
answering. `WidgetFrame` attached the bridge on the iframe's `load` event, but a
widget's script runs *during parsing* and calls `app.connect()` immediately —
so the handshake request went out before the host installed its listener, and
`postMessage` does not buffer.

The failure mode is nasty: no error on either side, no CSP violation, no
rejected promise. The widget simply hangs, and the host has nothing to log. It
would have looked like "some widgets don't work".

Fix: attach when the iframe element exists, before navigation. `contentWindow`
is a WindowProxy whose identity is stable across the iframe's navigation, so the
transport's `event.source` filter still matches once `app://` has loaded.

This is a host-implementation finding rather than a spec one, and it is the
clearest argument in the register for exercising code rather than typechecking
it: the bridge had been written, reviewed and shipped in a green build while
being incapable of completing a single handshake.

### F29 — mounting had no approval check

`mountWidget` is the only path to a mount token. Before this it did not consult
`widget_approvals` at all, so once the consent sheet existed it would have been
decorative — the same shape as F11 ("a control you can skip is not a control").
Now a widget with no approval row cannot be mounted by any path, and the check
sits in a named function with its own tests rather than inside an IPC handler,
where the next handler someone adds would bypass it.

### F30 — the renderer sends selections, not decisions

The consent sheet runs in the renderer, so its contents are only as trustworthy
as the renderer. If `widgets:approve` had written what it was handed, a
compromised or buggy sheet could grant a tool the server never exposed, a
permission it never requested, or a CSP domain the validator had already
refused.

Main therefore rebuilds the consent request from its own view of the server and
intersects the incoming selections against it. The renderer chooses *from* a set;
it does not define the set. The e2e submits `a_tool_that_does_not_exist` and an
unrequested `camera` permission and asserts neither is granted.

This is the same shape as the mount token (F29) and the CSP re-validation on
serve: at every boundary the renderer is treated as a source of requests, never
of authority.

### F19 — why the banner lives in the shell's DOM

A fullscreen widget can draw a convincing copy of any dialog, including the
consent sheet and the F7 tamper alert. Two mitigations, both structural rather
than visual:

1. The banner is rendered by the shell, outside every widget frame. A widget
   cannot paint over it because it is not inside the widget's frame at all.
2. Consent sheets are *queued* while a widget holds the window rather than
   racing it. A security dialog that appears while a widget owns the screen is
   a dialog the widget could have drawn itself, and the user has no way to tell.

### F31 — the app could not be used, and every test passed

`servers:add` worked. Nothing in the UI called it. A person launching the app
saw "No servers configured yet" and a Discover button needing a server they had
no way to create.

215 unit tests and 30 e2e checks were green throughout, because every one of
them started from a server row the harness had inserted itself. The suite
answered "does the pipeline work" and was never asked "can someone use this".
Those came apart silently, and no amount of adding tests of the same shape would
have closed the gap — the missing test was the one that starts from nothing.

The e2e now opens the real shell against an empty database, asserts it says so,
fills in the form, submits, and continues from there. Adding a server also now
routes through `confirmServerSpec`, which shows the resolved command line before
anything is written: a stdio spec is a program the host will run on every start,
and F7's HMAC detects later tampering, not a command the user waved through at
the outset.

The general lesson, worth more than the fix: a test suite built entirely from
the inside will confirm the parts you built and stay silent about whether they
add up to anything. At least one test has to enter through the front door.

### F32 — a security rule that would have blocked the whole ecosystem

`servers:add` required https for remote servers. That reads as obviously
correct, and it would have rejected **every** official MCP Apps example server:
all 19 serve `http://localhost`.

Loopback traffic does not cross a network where it could be intercepted, so the
rule that protects remote servers bought nothing here and cost all of them. The
check now allows `http` for `localhost`, `127.0.0.1` and `[::1]` only.

Worth noting how it was found: not by review, but by trying to run real servers.
The rule had a test asserting non-https was refused — the test agreed with the
code and both were wrong about the world.
