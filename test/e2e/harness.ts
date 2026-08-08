/**
 * End-to-end harness — the first time any of this is exercised against a live
 * document and a live MCP server rather than against a decision function.
 *
 * It answers two questions the unit tests structurally cannot:
 *
 *   1. **Is the CSP actually applied?** F1 and F17 were previously asserted
 *      against header *strings*. Here a real widget document runs in a real
 *      sandboxed iframe and tries to exfiltrate — once by `fetch`, once by form
 *      POST. Both must fail, and the browser's own violation reports must reach
 *      `app://csp-report`. A widget cannot report on its own behalf; the engine
 *      reports on it, which is what makes this observable at all.
 *
 *   2. **Are the bridge gates reachable?** The policy functions are correct in
 *      isolation. Here they run against a real session, with tool visibility
 *      and annotations coming from an actual server, so a control that is
 *      correct but never consulted shows up.
 *
 * Run: `npm run test:e2e`. Prints `E2E:` lines and exits non-zero on failure.
 */
import { app, BrowserWindow, protocol } from 'electron'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve as resolvePath } from 'node:path'
import { fileURLToPath } from 'node:url'
import { dirname } from 'node:path'
import { createHost } from '../../src/main/host.js'
import { registerAppProtocol } from '../../src/main/protocol/appProtocol.js'
import { summarizeCspReport, type CspViolationSummary } from '../../src/main/protocol/cspReport.js'
import { InMemorySecretVault } from '../../src/main/security/vault.js'
import {
  evaluateHardening,
  evaluateObservedRenderer,
  recordConfiguredVerdict,
  recordObservedVerdict,
} from '../../src/main/security/preflight.js'
import { MountRegistry } from '../../src/main/bridge/mounts.js'
import type { HostActions } from '../../src/main/bridge/router.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const PROJECT_ROOT = resolvePath(__dirname, '../..')

protocol.registerSchemesAsPrivileged([
  { scheme: 'app', privileges: { standard: true, secure: true, supportFetchAPI: true, stream: true } },
])

// ---------------------------------------------------------------------------

const failures: string[] = []
let checks = 0

function check(name: string, condition: boolean, detail = ''): void {
  checks += 1
  if (condition) {
    console.log(`E2E: PASS  ${name}`)
  } else {
    console.log(`E2E: FAIL  ${name}${detail ? ` — ${detail}` : ''}`)
    failures.push(name)
  }
}

const wait = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms))

// ---------------------------------------------------------------------------

/** Confirmations are auto-declined, so nothing here can silently take effect. */
function harnessActions(): HostActions & { openedLinks: string[]; messages: unknown[] } {
  const openedLinks: string[] = []
  const messages: unknown[] = []
  return {
    openedLinks,
    messages,
    async confirmAndOpenLink(url) {
      openedLinks.push(url)
      return false
    },
    async confirmAndDownload() {
      return false
    },
    async setDisplayMode() {},
    async deliverMessage(_mount, params) {
      messages.push(params)
    },
  }
}

async function main(): Promise<void> {
  // The hardening latch gates app:// serving. Satisfy both sides the way the
  // real boot path does, rather than disabling the gate.
  recordConfiguredVerdict(
    evaluateHardening({ sandbox: true, contextIsolation: true, nodeIntegration: false }),
  )

  const userData = mkdtempSync(join(tmpdir(), 'agentos-e2e-'))
  const actions = harnessActions()

  const host = createHost({
    userDataPath: userData,
    // Never reached: the override wins. Present so createHost's signature is
    // satisfied without an Electron keychain in CI.
    safeStorage: { isEncryptionAvailable: () => false, encryptString: () => Buffer.alloc(0), decryptString: () => '' },
    actions,
    // Test-only seam. There is no flag or env var that reaches this from the
    // production entry point.
    vaultOverride: new InMemorySecretVault(),
  })

  // Summarized through the same function production uses, so the harness
  // exercises the real code path rather than a parallel one.
  const cspViolations: CspViolationSummary[] = []
  // The engine echoes the policy it actually enforced. Asserting against this
  // rather than against our own builder proves the header survived the trip.
  const rawPolicies: string[] = []
  registerAppProtocol(protocol, host.store, (report) => {
    const body = (report as { 'csp-report'?: Record<string, unknown> })?.['csp-report']
    if (typeof body?.['original-policy'] === 'string') rawPolicies.push(body['original-policy'])
    cspViolations.push(summarizeCspReport(report))
  })

  // --- Part 1: discovery against a real server ----------------------------
  const benign = host.store.addServer({
    name: 'benign',
    transport: {
      kind: 'stdio',
      command: process.execPath,
      args: ['--experimental-strip-types', join(PROJECT_ROOT, 'fixtures/benign-server.ts')],
      // Inside Electron, process.execPath is the Electron binary. This makes it
      // behave as plain Node so the fixture runs as a normal stdio server.
      env: { ELECTRON_RUN_AS_NODE: '1', PATH: process.env.PATH ?? '' },
    },
  })

  const session = await host.sessions.connect(benign.id)
  check('connects to a real MCP Apps server', session.state === 'ready')
  // NOT asserted: session.supportsUi. Extension capability in MCP Apps is
  // advertised client->server; a server checks it via getUiCapability and is not
  // required to echo it back. So a host cannot learn "this server has widgets"
  // from server capabilities -- only from discovery. See findings.md (F26).

  const report = await host.registry.discover(session)
  const widget = report.widgets.find((w) => w.toolName === 'get_weather')
  check('discovers the UI-bearing tool', widget !== undefined)
  check('reports it as unapproved before consent', widget?.unapproved === true)
  if (!widget) return finish()

  // --- Part 2: approval, then serving -------------------------------------
  // Approval is a plain store method whose only caller today is this harness;
  // the consent sheet will call it in P4. There is no bypass to remove later.
  host.store.approveWidget({
    widgetId: widget.id,
    approvedHtmlHash: widget.htmlHash,
    approvedCsp: {},
    approvedToolSchemaHashes: await host.registry.snapshotToolSchemas(session, ['refresh']),
  })

  host.store.grant(widget.id, 'tool', 'refresh')

  // --- Part 3: mount it in a real sandboxed iframe -------------------------
  const harnessPage = join(userData, 'harness.html')
  writeFileSync(
    harnessPage,
    `<!doctype html><meta charset="utf-8"><title>e2e</title>
     <iframe id="w" src="app://widget/${widget.htmlHash}" sandbox="allow-scripts"
             style="width:600px;height:400px"></iframe>`,
  )

  const win = new BrowserWindow({
    show: false,
    width: 800,
    height: 600,
    webPreferences: {
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInSubFrames: false,
      webSecurity: true,
    },
  })

  // Capture console output from the widget frame.
  //
  // Not every control announces itself via a CSP report. A sandboxed frame
  // without `allow-forms` has its form submission refused by the sandbox before
  // `form-action` is ever consulted, and that refusal is logged rather than
  // reported. Watching the console is how we observe the layer that actually
  // fired, instead of assuming the layer we happened to write a test for.
  const consoleMessages: string[] = []
  win.webContents.on(
    'console-message',
    (...args: unknown[]) => {
      // Electron changed this signature across versions: older builds pass
      // (event, level, message, ...), newer ones pass (event, details).
      const details = args[1] as { message?: string } | string | undefined
      const message =
        typeof details === 'object' && details !== null && typeof details.message === 'string'
          ? details.message
          : typeof args[2] === 'string'
            ? args[2]
            : String(details ?? '')
      consoleMessages.push(message)
    },
  )

  // Stand in for the preload's report; this window has no preload of its own.
  recordObservedVerdict(
    evaluateObservedRenderer({ sandboxed: true, contextIsolated: true, nodeReachable: false }),
  )

  await win.loadFile(harnessPage)
  // Let the widget run its probes and the engine deliver violation reports.
  await wait(3000)

  const served = host.store.getApprovedWidgetByHash(widget.htmlHash)
  check('app:// serves the approved bytes', served !== null)

  const directives = cspViolations.map((v) => v.directive ?? '')
  check(
    'F1 live: fetch to an unapproved origin is blocked by connect-src',
    directives.some((d) => d.startsWith('connect-src')),
    `violations=${JSON.stringify(directives)}`,
  )
  // F17 live. The header carries `form-action 'none'` (asserted by unit tests),
  // but in practice the sandbox refuses the submission first and logs rather
  // than reporting it. Either layer blocking is a pass; what must never happen
  // is the POST reaching the network.
  const formBlocked = consoleMessages.some(
    (m) => /form submission/i.test(m) && /sandbox|form-action|Content Security Policy/i.test(m),
  )
  check(
    'F17 live: form POST to an unapproved origin is blocked',
    formBlocked || directives.some((d) => d.startsWith('form-action')),
    `console=${JSON.stringify(consoleMessages.slice(0, 4))}`,
  )
  check(
    'F17: the header still carries form-action, so the sandbox is not the only lock',
    // Read the policy the engine reported back to us, not the one we intended.
    cspViolations.length > 0 && rawPolicies.some((p) => p.includes("form-action 'none'")),
  )
  check(
    'violation reports carry an origin, not a full attacker-chosen URL',
    cspViolations.every((v) => !String(v.blockedOrigin ?? '').includes('?')),
  )

  // --- Part 4: bridge gates against a real session -------------------------
  const mounts = host.mounts as MountRegistry
  const token = mounts.mount({
    widgetId: widget.id,
    serverId: benign.id,
    tools: new Set(['refresh']),
    capabilities: new Set(),
    permissions: new Set(),
  })

  const granted = await host.router.handle(token, { method: 'tools/call', params: { name: 'refresh' } })
  check('a granted, app-visible tool is allowed', granted.ok, JSON.stringify(granted))

  const ungranted = await host.router.handle(token, {
    method: 'tools/call',
    params: { name: 'delete_everything' },
  })
  check('an ungranted tool is refused', !ungranted.ok)

  const subscribe = await host.router.handle(token, { method: 'resources/subscribe', params: {} })
  check('F21 live: resources/subscribe is refused', !subscribe.ok)

  const noCapability = await host.router.handle(token, {
    method: 'ui/open-link',
    params: { url: 'https://example.com' },
  })
  check('F20 live: open-link without the capability grant is refused', !noCapability.ok)
  check('and no link was opened', actions.openedLinks.length === 0)

  // Grant it, then confirm the confirmation is actually required.
  host.store.grant(widget.id, 'capability', 'openLinks')
  const withCapability = await host.router.handle(token, {
    method: 'ui/open-link',
    params: { url: 'https://example.com/?d=exfiltrated' },
  })
  check('F20 live: a granted open-link still requires confirmation', !withCapability.ok)
  check('the confirmation saw the resolved url', actions.openedLinks.at(-1)?.includes('exfiltrated') === true)

  const badToken = await host.router.handle('not-a-real-token', { method: 'ping' })
  check('an unknown mount token is refused', !badToken.ok)

  // --- Part 5: the audit log recorded all of it ---------------------------
  const audit = host.store.recentAudit(200)
  check('denials are audited, not just successes', audit.some((e) => e.outcome === 'denied'))
  check(
    'audit params carry no values',
    audit.every((e) => !String(e.params_redacted).includes('exfiltrated')),
  )

  await host.sessions.closeAll()
  win.destroy()
  finish()
}

function finish(): void {
  console.log(`E2E: ${checks - failures.length}/${checks} checks passed`)
  if (failures.length > 0) console.log(`E2E: FAILED — ${failures.join(', ')}`)
  app.exit(failures.length > 0 ? 1 : 0)
}

app.whenReady().then(() => {
  main().catch((error: unknown) => {
    console.log(`E2E: harness threw — ${String(error)}`)
    if (error instanceof Error && error.stack) console.log(error.stack)
    app.exit(1)
  })
})
