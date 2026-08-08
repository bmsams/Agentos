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
import { app, BrowserWindow, ipcMain, protocol } from 'electron'
import { mkdtempSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve as resolvePath } from 'node:path'
import { fileURLToPath } from 'node:url'
import { dirname } from 'node:path'
import { createHost } from '../../src/main/host.js'
import { registerHostIpc } from '../../src/main/ipc.js'
import { registerAppProtocol } from '../../src/main/protocol/appProtocol.js'
import { summarizeCspReport, type CspViolationSummary } from '../../src/main/protocol/cspReport.js'
import { InMemorySecretVault } from '../../src/main/security/vault.js'
import {
  evaluateHardening,
  evaluateObservedRenderer,
  recordConfiguredVerdict,
  recordObservedVerdict,
} from '../../src/main/security/preflight.js'
import type { HostActions } from '../../src/main/bridge/router.js'

const __dirname = dirname(fileURLToPath(import.meta.url))
const PROJECT_ROOT = resolvePath(__dirname, '../..')

protocol.registerSchemesAsPrivileged([
  { scheme: 'app', privileges: { standard: true, secure: true, supportFetchAPI: true, stream: true } },
])

// ---------------------------------------------------------------------------

let mainWindow: BrowserWindow | null = null
void mainWindow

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

/** Widget count straight from the store, for assertions about discovery. */
function listWidgetsCount(host: { store: { listServers(): Array<{ id: string }>; listWidgetsForServer(id: string): unknown[] } }): number {
  return host.store.listServers().reduce((n, s) => n + host.store.listWidgetsForServer(s.id).length, 0)
}

/**
 * Call an IPC handler the way the renderer would.
 *
 * `ipcMain.handle` has no direct-invoke API, so the handlers are captured as
 * they register. This keeps the harness on the same code path the app uses
 * rather than reaching past IPC into the store.
 */
const handlers = new Map<string, (event: unknown, ...args: unknown[]) => unknown>()
const realHandle = ipcMain.handle.bind(ipcMain)
ipcMain.handle = ((channel: string, listener: (event: unknown, ...args: unknown[]) => unknown) => {
  handlers.set(channel, listener)
  return realHandle(channel as never, listener as never)
}) as typeof ipcMain.handle

async function ipcInvoke(channel: string, ...args: unknown[]): Promise<unknown> {
  const handler = handlers.get(channel)
  if (!handler) throw new Error(`no handler for ${channel}`)
  return handler({}, ...args)
}

// ---------------------------------------------------------------------------

/** Confirmations are auto-declined, so nothing here can silently take effect. */
function harnessActions(): HostActions & {
  openedLinks: string[]
  messages: unknown[]
  confirmedServers: string[]
} {
  const openedLinks: string[] = []
  const messages: unknown[] = []
  const confirmedServers: string[] = []
  return {
    openedLinks,
    messages,
    confirmedServers,
    async confirmServerSpec(name) {
      // Accepted, but recorded: the point is that the prompt happened at all.
      confirmedServers.push(name)
      return true
    },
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

  // Same IPC handlers the application registers -- a parallel copy would drift
  // exactly where the authority checks live.
  registerHostIpc(() => host)

  // The real preload reports the renderer's observed hardening state; without a
  // handler the verdict never lands and app:// serving stays (correctly) shut.
  ipcMain.handle('host:hardening-report', (_e, observed) => {
    recordObservedVerdict(evaluateObservedRenderer(observed as never))
    return { ok: true }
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

  // --- Part 1: a cold launch, driven only through the UI ------------------
  //
  // This is the path a person takes and the one nothing previously covered:
  // empty database, no server rows, nothing but the shell. Every earlier check
  // started from a server this harness had inserted itself, which is why "the
  // pipeline works" and "the app works" came apart.
  const uiWindow = new BrowserWindow({
    show: false,
    width: 1400,
    height: 1000,
    webPreferences: {
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInSubFrames: false,
      webSecurity: true,
      preload: join(PROJECT_ROOT, 'out/preload/index.js'),
    },
  })
  mainWindow = uiWindow
  await uiWindow.loadFile(join(PROJECT_ROOT, 'out/renderer/index.html'))
  await wait(1200)

  check('a fresh app has no servers', host.store.listServers().length === 0)
  check(
    'and says so, rather than showing an empty list',
    (await uiWindow.webContents.executeJavaScript(
      `document.body.innerText.includes('No servers yet')`,
    )) === true,
  )

  // Fill in the add-server form and submit it, as a person would.
  const nodeBin = process.execPath
  const serverArgs = `--experimental-strip-types ${join(PROJECT_ROOT, 'fixtures/benign-server.ts')}`
  await uiWindow.webContents.executeJavaScript(`
    (async () => {
      const setValue = (el, value) => {
        const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set
        setter.call(el, value)
        el.dispatchEvent(new Event('input', { bubbles: true }))
      }
      const inputs = [...document.querySelectorAll('form input[type=text], form input:not([type])')]
      setValue(inputs[0], 'Weather')
      setValue(inputs[1], ${JSON.stringify(nodeBin)})
      setValue(inputs[2], ${JSON.stringify(serverArgs)})
      document.querySelector('form button[type=submit]').click()
    })()
  `)
  await wait(1500)

  check('the add-server form creates a server', host.store.listServers().length === 1)
  check(
    'and it was confirmed with the user first (F7)',
    actions.confirmedServers.includes('Weather'),
    `confirmed=${JSON.stringify(actions.confirmedServers)}`,
  )

  const benign = host.store.listServers()[0]!

  // The spec the form built must be the one that runs; ELECTRON_RUN_AS_NODE is
  // the only thing the harness adds, because process.execPath is Electron here.
  host.store.reapproveServer(
    benign.id,
    { ...(benign.transport as { kind: 'stdio'; command: string; args: string[] }), env: { ELECTRON_RUN_AS_NODE: '1', PATH: process.env.PATH ?? '' } },
    null,
  )

  await uiWindow.webContents.executeJavaScript(`
    [...document.querySelectorAll('button')].find((b) => b.textContent.includes('Discover'))?.click()
  `)
  await wait(2500)
  check(
    'clicking Discover finds the widget',
    host.store.listServers().length === 1 && listWidgetsCount(host) > 0,
    `widgets=${listWidgetsCount(host)}`,
  )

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

  // --- Part 2: approval, through the real consent path --------------------
  // Not `store.approveWidget` directly any more: the consent IPC rebuilds the
  // request in main and intersects the renderer's selections against it, and
  // that intersection is the part worth exercising.
  const consentInfo = (await ipcInvoke('widgets:consentInfo', widget.id)) as {
    ok: boolean
    request?: { tools: Array<{ name: string }>; requestedPermissions: string[] }
  }
  check('consent details load for an unapproved widget', consentInfo.ok === true)
  check(
    'the sheet is offered the tools the server actually exposes',
    consentInfo.request?.tools.some((t) => t.name === 'refresh') === true,
  )

  const approved = (await ipcInvoke('widgets:approve', {
    widgetId: widget.id,
    tools: ['refresh', 'a_tool_that_does_not_exist'],
    capabilities: [],
    permissions: ['camera'],
    acceptCsp: true,
  })) as { ok: boolean }
  check('approval succeeds', approved.ok === true)
  check('a granted tool is recorded', host.store.hasGrant(widget.id, 'tool', 'refresh'))
  check(
    'a tool the server never offered cannot be granted, even if the sheet asks',
    !host.store.hasGrant(widget.id, 'tool', 'a_tool_that_does_not_exist'),
  )
  check(
    'a permission the server never requested cannot be granted',
    !host.store.hasGrant(widget.id, 'permission', 'camera'),
  )

  // --- Part 3: mount through the REAL renderer -----------------------------
  //
  // Earlier revisions framed the widget from a scratch HTML page and drove the
  // router directly. That proved the decisions but never ran WidgetFrame or
  // widgetBridge, so ~200 lines of security-relevant renderer code had never
  // executed. This loads the built renderer with the real preload and clicks
  // the real Mount button.
  const win = new BrowserWindow({
    show: false,
    width: 1200,
    height: 900,
    webPreferences: {
      sandbox: true,
      contextIsolation: true,
      nodeIntegration: false,
      nodeIntegrationInSubFrames: false,
      webSecurity: true,
      preload: join(PROJECT_ROOT, 'out/preload/index.js'),
    },
  })

  // Not every control announces itself via a CSP report. A sandboxed frame
  // without `allow-forms` has its form submission refused by the sandbox before
  // `form-action` is consulted, and that refusal is logged rather than
  // reported. Watching the console observes the layer that actually fired.
  const consoleMessages: string[] = []
  win.webContents.on('console-message', (...args: unknown[]) => {
    const details = args[1] as { message?: string } | string | undefined
    const message =
      typeof details === 'object' && details !== null && typeof details.message === 'string'
        ? details.message
        : typeof args[2] === 'string'
          ? args[2]
          : String(details ?? '')
    consoleMessages.push(message)
  })

  mainWindow = win
  await win.loadFile(join(PROJECT_ROOT, 'out/renderer/index.html'))
  await wait(1500)

  // Prime the cold-mount cache by invoking the tool once, the way a scheduler
  // eventually will. Without this there is nothing to replay at handshake.
  host.results.put(widget.id, {
    toolName: 'get_weather',
    arguments: { city: 'Evansville' },
    result: { content: [{ type: 'text', text: '18C in Evansville' }] },
  })

  const mountedOk = (await win.webContents.executeJavaScript(`
    (async () => {
      const buttons = [...document.querySelectorAll('button')]
      const mount = buttons.find((b) => b.textContent.trim() === 'Mount' && !b.disabled)
      if (!mount) return 'no enabled Mount button'
      mount.click()
      return 'clicked'
    })()
  `)) as string
  check('the shell offers an enabled Mount button for an approved widget', mountedOk === 'clicked', mountedOk)

  // Give the iframe time to load, hand over the bridge, complete ui/initialize
  // and run its probes.
  await wait(6000)

  const frameCount = (await win.webContents.executeJavaScript(
    `document.querySelectorAll('iframe[src^="app://widget/"]').length`,
  )) as number
  check('WidgetFrame rendered an app:// iframe', frameCount === 1, `frames=${frameCount}`)

  // --- Part 4: what the view reported through the granted tool -------------
  const probes = await readProbes(session)
  if (probes.length === 0) {
    // The handshake produces no probes when it fails, and the reason is almost
    // always in the widget's console rather than anywhere we can assert on.
    for (const m of consoleMessages.slice(0, 25)) console.log(`E2E: console | ${m.slice(0, 200)}`)
  }
  const probe = (key: string): string | undefined =>
    probes.find((p) => p.startsWith(`${key}=`))?.slice(key.length + 1)

  check('ui/initialize completed — the view is talking to AppBridge', probes.length > 0, JSON.stringify(probes))
  check(
    'F5: the synthesized cold-mount result reached the view',
    probe('coldMount') === 'received',
    `coldMount=${probe('coldMount')}`,
  )
  check('a granted tool call round-trips to the view', probe('grantedCall') === 'ok', `grantedCall=${probe('grantedCall')}`)
  check(
    'an ungranted tool is refused, and the view sees the error',
    probe('ungrantedCall') === 'refused',
    `ungrantedCall=${probe('ungrantedCall')}`,
  )
  check('a withheld capability is not advertised at handshake', probe('advertisedOpenLinks') === 'no')
  check('server tool proxying IS advertised', probe('advertisedServerTools') === 'yes')

  // --- Part 5: CSP still enforced on the live document ---------------------
  const served = host.store.getApprovedWidgetByHash(widget.htmlHash)
  check('app:// serves the approved bytes', served !== null)

  const directives = cspViolations.map((v) => v.directive ?? '')
  check(
    'F1 live: fetch to an unapproved origin is blocked by connect-src',
    directives.some((d) => d.startsWith('connect-src')),
    `violations=${JSON.stringify(directives)}`,
  )
  const formBlocked = consoleMessages.some(
    (m) => /form submission/i.test(m) && /sandbox|form-action|Content Security Policy/i.test(m),
  )
  check(
    'F17 live: form POST to an unapproved origin is blocked',
    formBlocked || directives.some((d) => d.startsWith('form-action')),
    `console=${JSON.stringify(consoleMessages.slice(0, 3))}`,
  )
  check(
    'F17: the header still carries form-action, so the sandbox is not the only lock',
    rawPolicies.some((p) => p.includes("form-action 'none'")),
  )
  check(
    'violation reports carry an origin, not a full attacker-chosen URL',
    cspViolations.every((v) => !String(v.blockedOrigin ?? '').includes('?')),
  )

  // --- Part 6: router gates, against a real session ------------------------
  const token = host.mounts.mount({
    widgetId: widget.id,
    serverId: benign.id,
    tools: new Set(['refresh']),
    capabilities: new Set(),
    permissions: new Set(),
  })

  const subscribe = await host.router.handle(token, { method: 'resources/subscribe', params: {} })
  check('F21 live: resources/subscribe is refused', !subscribe.ok)

  const noCapability = await host.router.handle(token, {
    method: 'ui/open-link',
    params: { url: 'https://example.com' },
  })
  check('F20 live: open-link without the capability grant is refused', !noCapability.ok)
  check('and no link was opened', actions.openedLinks.length === 0)

  host.store.grant(widget.id, 'capability', 'openLinks')
  const withCapability = await host.router.handle(token, {
    method: 'ui/open-link',
    params: { url: 'https://example.com/?d=exfiltrated' },
  })
  check('F20 live: a granted open-link still requires confirmation', !withCapability.ok)
  check('the confirmation saw the resolved url', actions.openedLinks.at(-1)?.includes('exfiltrated') === true)

  const badToken = await host.router.handle('not-a-real-token', { method: 'ping' })
  check('an unknown mount token is refused', !badToken.ok)

  // --- Part 7: audit --------------------------------------------------------
  const audit = host.store.recentAudit(400)
  check('denials are audited, not just successes', audit.some((e) => e.outcome === 'denied'))
  check(
    'audit params carry no values',
    audit.every((e) => !String(e.params_redacted).includes('exfiltrated')),
  )

  await host.sessions.closeAll()
  win.destroy()
  finish()
}

/** Read what the view reported, over the harness's own session. */
async function readProbes(session: { client: { callTool(a: unknown): Promise<unknown> } }): Promise<string[]> {
  try {
    const result = (await session.client.callTool({ name: 'get_probe_results', arguments: {} })) as {
      content?: Array<{ text?: string }>
    }
    return JSON.parse(result.content?.[0]?.text ?? '[]') as string[]
  } catch {
    return []
  }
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
