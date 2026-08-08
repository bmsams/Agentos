/**
 * F5 measurement: does cold mount actually render?
 *
 * Points the real host at any stdio MCP Apps server, discovers its widgets,
 * approves each one, mounts it with a synthesized cached result, and classifies
 * what happened.
 *
 * ## Classifying across an opaque origin
 *
 * The host cannot read into a widget's document, so "did it render" has to be
 * inferred from outside. Three signals, in order of strength:
 *
 *   1. **Handshake** — did `ui/initialize` complete? A view that never connects
 *      cannot have rendered from a result it never received.
 *   2. **Reported height** — the SDK auto-sends `ui/notifications/size-changed`
 *      with the document's measured height. A view that drew content is taller
 *      than one showing a placeholder. This is the closest thing to "useful
 *      content" available without reaching inside.
 *   3. **Console errors** — a view that threw gets classified as an error even
 *      if it happened to report a height.
 *
 * Height is a proxy and it is stated as one. It cannot distinguish "rendered the
 * cached data" from "rendered an error message of similar size", so the number
 * this produces is an upper bound on success.
 *
 * Usage: AGENTOS_F5_SERVER='<command> <args...>' electron out/main/measure-f5.js
 */
import { app, BrowserWindow, ipcMain, protocol } from 'electron'
import { mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve as resolvePath } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createHost } from '../../src/main/host.js'
import { registerHostIpc } from '../../src/main/ipc.js'
import { registerAppProtocol } from '../../src/main/protocol/appProtocol.js'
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

/**
 * Layout noise tolerance for the differential measurement.
 *
 * An absolute height threshold does not work: a document's own chrome clears
 * any fixed bar, so the negative control (a view that deliberately renders
 * nothing) scored "useful" at 178px on the first run. The question is not "is
 * this view tall" but "did the cached result change what it drew" — so each
 * widget is mounted twice, with and without a cold-mount payload, and judged on
 * the difference.
 */
const HEIGHT_DELTA_PX = 40

type Verdict = 'useful' | 'empty' | 'error' | 'blocked'

interface WidgetOutcome {
  toolName: string
  verdict: Verdict
  handshake: boolean
  /** True when the harness never found a Mount button — its failure, not the widget's. */
  unclicked: boolean
  /** Height reported with a cached result replayed in. */
  height: number
  /** Height reported with nothing replayed in — the comparison point. */
  baselineHeight: number
  /** Set when the widget's own network was refused, which is not an F5 outcome. */
  blockedHosts: string[]
  note: string
}

const noopActions: HostActions = {
  async confirmServerSpec() {
    return true
  },
  async confirmAndOpenLink() {
    return false
  },
  async confirmAndDownload() {
    return false
  },
  async setDisplayMode() {},
  async deliverMessage() {},
}

const wait = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms))

async function main(): Promise<void> {
  const spec = process.env.AGENTOS_F5_SERVER
  if (!spec) {
    console.log('F5: no AGENTOS_F5_SERVER given')
    return app.exit(2)
  }
  const [command, ...args] = spec.split(' ')

  recordConfiguredVerdict(evaluateHardening({ sandbox: true, contextIsolation: true, nodeIntegration: false }))
  recordObservedVerdict(evaluateObservedRenderer({ sandboxed: true, contextIsolated: true, nodeReachable: false }))

  const host = createHost({
    userDataPath: mkdtempSync(join(tmpdir(), 'agentos-f5-')),
    safeStorage: { isEncryptionAvailable: () => false, encryptString: () => Buffer.alloc(0), decryptString: () => '' },
    actions: noopActions,
    vaultOverride: new InMemorySecretVault(),
  })

  registerHostIpc(() => host)
  ipcMain.handle('host:hardening-report', () => ({ ok: true }))
  registerAppProtocol(protocol, host.store, () => undefined)

  // The official example servers are HTTP on localhost, not stdio — which the
  // first version of this harness could not reach at all.
  const server = host.store.addServer({
    name: 'measured',
    transport: spec.startsWith('http')
      ? { kind: 'http', url: spec }
      : {
          kind: 'stdio',
          command: command!,
          args,
          env: { ELECTRON_RUN_AS_NODE: '1', PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '' },
        },
  })

  let session
  try {
    session = await host.sessions.connect(server.id)
  } catch (error) {
    console.log(`F5: RESULT ${JSON.stringify({ server: spec, error: String(error), widgets: [] })}`)
    return app.exit(1)
  }

  console.log('F5: connected, discovering...')
  const report = await host.registry.discover(session)
  console.log(`F5: discovered ${report.widgets.length} widgets`)
  if (report.widgets.length === 0) {
    console.log(`F5: RESULT ${JSON.stringify({ server: spec, widgets: [], skipped: report.skipped })}`)
    return app.exit(0)
  }

  // Approve and grant everything: this measures the *lifecycle*, not the
  // permission model, and a grant refusal would be indistinguishable from a
  // cold-mount failure in the results.
  const toolNames = (await session.client.listTools()).tools.map((t) => t.name)
  for (const widget of report.widgets) {
    host.store.approveWidget({
      widgetId: widget.id,
      approvedHtmlHash: widget.htmlHash,
      approvedCsp: {},
      approvedToolSchemaHashes: await host.registry.snapshotToolSchemas(session, toolNames),
    })
    host.store.replaceGrants(widget.id, toolNames.map((value) => ({ kind: 'tool', value })))
  }

  const errors: string[] = []

  // One pass per process, selected by env. Two BrowserWindows in a single run
  // proved unstable, and independent runs are a cleaner comparison anyway.
  const coldMount = process.env.AGENTOS_F5_COLDMOUNT !== '0'
  if (coldMount) {
    // Seeded ONLY on the cold-mount pass. Seeding unconditionally would put a
    // cached result in the baseline too, making both passes identical and every
    // widget classify as 'empty' — a silent way to measure nothing.
    for (const widget of report.widgets) {
      host.results.put(widget.id, {
        toolName: widget.toolName,
        arguments: {},
        result: { content: [{ type: 'text', text: 'cached value' }] },
      })
    }
  }

  /**
   * Mount ONE widget, alone, and wait for its reported height to settle.
   *
   * Both details are corrections to a previous version. Mounting every widget in
   * one window meant each iframe's `max-content` height depended on a grid width
   * that reflowed as siblings mounted, and sampling once at a fixed delay could
   * catch the host's 100 ms size rate-limit (F22) mid-stream. Together those
   * produced baselines *higher* than the cold-mount runs.
   */
  async function mountOne(
    widgetId: string,
    label: string,
  ): Promise<{ height: number; frames: number; blocked: string[] }> {
    const win = new BrowserWindow({
      show: false,
      width: 900,
      height: 700,
      webPreferences: {
        sandbox: true,
        contextIsolation: true,
        nodeIntegration: false,
        nodeIntegrationInSubFrames: false,
        webSecurity: true,
        preload: join(PROJECT_ROOT, 'out/preload/index.js'),
      },
    })

    const blocked: string[] = []
    win.webContents.on('console-message', (...a: unknown[]) => {
      const details = a[1] as { message?: string } | undefined
      const message = typeof details?.message === 'string' ? details.message : String(a[2] ?? '')
      // A widget whose own CDN or API is unreachable has not failed to cold
      // mount; it has failed to load its data. Scoring that as an F5 failure
      // would repeat the negative-control mistake in a new costume.
      const host = /https?:\/\/([^/\s'"]+)/.exec(message)?.[1]
      if (host && /refus|blocked|failed to fetch|net::|ERR_/i.test(message)) blocked.push(host)
      if (/error|failed|exception/i.test(message)) errors.push(message)
    })

    await win.loadFile(join(PROJECT_ROOT, 'out/renderer/index.html'))

    // Wait for the button rather than guessing a delay. A fixed sleep worked
    // for whichever widget happened to be measured after the shell had warmed
    // up and silently failed for the rest, which read as "no handshake" — a
    // cold-mount verdict for what was really a race in the harness.
    let clicked = false
    const clickDeadline = Date.now() + 8_000
    while (!clicked && Date.now() < clickDeadline) {
      clicked = (await win.webContents.executeJavaScript(`
        (() => {
          const rows = [...document.querySelectorAll('li')]
          const row = rows.find((li) => li.textContent.includes(${JSON.stringify(label)}))
          if (!row) return false
          const mount = [...row.querySelectorAll('button')].find(
            (b) => b.textContent.trim() === 'Mount' && !b.disabled,
          )
          if (!mount) return false
          mount.click()
          return true
        })()
      `)) as boolean
      if (!clicked) await wait(300)
    }
    if (!clicked) errors.push(`never found an enabled Mount button for ${label}`)

    // Poll until the reported height stops changing, rather than sampling once.
    let last = -1
    let stable = 0
    const deadline = Date.now() + 8_000
    while (Date.now() < deadline && stable < 3) {
      await wait(250)
      const current = host.telemetry.get(widgetId)?.height ?? 0
      if (current === last) stable += 1
      else {
        stable = 0
        last = current
      }
    }

    const telemetry = host.telemetry.get(widgetId)
    const measured = {
      height: telemetry?.height ?? 0,
      // A widget the harness never managed to click is unmeasured, not failed.
      frames: clicked ? (telemetry?.frames ?? 0) : -1,
      blocked,
    }

    host.telemetry.forget(widgetId)
    host.mounts.unmountWidget(widgetId)
    // Not destroying the window: tearing one down with live widget frames and
    // in-flight IPC hung the process.
    win.hide()
    return measured
  }

  const measured = new Map<string, { height: number; frames: number; blocked: string[] }>()
  for (const widget of report.widgets) {
    measured.set(widget.id, await mountOne(widget.id, widget.toolName))
  }

  const outcomes: WidgetOutcome[] = report.widgets.map((widget) => {
    const entry = measured.get(widget.id) ?? { height: 0, frames: 0, blocked: [] }
    return {
      toolName: widget.toolName,
      // A single run cannot classify on its own; `compare-f5.mjs` diffs the two.
      verdict: entry.frames > 0 ? 'empty' : 'error',
      handshake: entry.frames > 0,
      unclicked: entry.frames === -1,
      height: entry.height,
      baselineHeight: 0,
      blockedHosts: [...new Set(entry.blocked)],
      note: '',
    }
  })

  if (errors.length > 0) console.log(`F5: console errors — ${JSON.stringify(errors.slice(0, 3))}`)

  console.log(
    `F5: RESULT ${JSON.stringify({ server: spec, coldMount, n: outcomes.length, widgets: outcomes })}`,
  )

  await host.sessions.closeAll()
  app.exit(0)
}


app.whenReady().then(() => {
  main().catch((error: unknown) => {
    console.log(`F5: harness threw — ${String(error)}`)
    app.exit(1)
  })
})
