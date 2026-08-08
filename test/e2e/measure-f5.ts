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

type Verdict = 'useful' | 'empty' | 'error'

interface WidgetOutcome {
  toolName: string
  verdict: Verdict
  handshake: boolean
  /** Height reported with a cached result replayed in. */
  height: number
  /** Height reported with nothing replayed in — the comparison point. */
  baselineHeight: number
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

  const server = host.store.addServer({
    name: 'measured',
    transport: {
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

    // The cached result a scheduler would hold. Shaped like a real tool result
    // rather than a sentinel, so views that inspect it behave normally.
    host.results.put(widget.id, {
      toolName: widget.toolName,
      arguments: {},
      result: { content: [{ type: 'text', text: 'cached value' }] },
    })
  }

  /** Mount every widget in one window and return the height each reported. */
  async function mountPass(label: string): Promise<Map<string, { height: number; frames: number }>> {
    // One window with everything mounted at once — which is what a dashboard
    // does, so this exercises concurrent mounts rather than avoiding them.
    const win = new BrowserWindow({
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

    win.webContents.on('console-message', (...a: unknown[]) => {
      const details = a[1] as { message?: string } | undefined
      const message = typeof details?.message === 'string' ? details.message : String(a[2] ?? '')
      if (/error|failed|exception/i.test(message)) errors.push(message)
    })

    await win.loadFile(join(PROJECT_ROOT, 'out/renderer/index.html'))
    await wait(1200)

    const clicked = (await win.webContents.executeJavaScript(`
      (async () => {
        const buttons = [...document.querySelectorAll('button')].filter(
          (b) => b.textContent.trim() === 'Mount' && !b.disabled,
        )
        buttons.forEach((b) => b.click())
        return buttons.length
      })()
    `)) as number
    console.log(`F5: [${label}] clicked ${clicked} Mount buttons`)

    // Load, hand over the bridge, complete ui/initialize, render, report height.
    await wait(8000)

    const measured = new Map<string, { height: number; frames: number }>()
    for (const widget of report.widgets) {
      const telemetry = host.telemetry.get(widget.id)
      measured.set(widget.id, { height: telemetry?.height ?? 0, frames: telemetry?.frames ?? 0 })
      host.telemetry.forget(widget.id)
      host.mounts.unmountWidget(widget.id)
    }

    // Deliberately not destroying the window: tearing one down with live
    // widget frames and in-flight IPC hung the process. app.exit() cleans up,
    // and this is one pass per process anyway.
    return measured
  }

  const errors: string[] = []

  // One pass per process. Two BrowserWindows in a single run proved unstable,
  // and independent runs are a cleaner comparison anyway: the baseline and the
  // cold-mount run share no in-process state at all.
  const coldMount = process.env.AGENTOS_F5_COLDMOUNT !== '0'
  if (coldMount) {
    for (const widget of report.widgets) {
      host.results.put(widget.id, {
        toolName: widget.toolName,
        arguments: {},
        result: { content: [{ type: 'text', text: 'cached value' }] },
      })
    }
  }

  const measured = await mountPass(coldMount ? 'with cold mount' : 'baseline')

  const outcomes: WidgetOutcome[] = report.widgets.map((widget) => {
    const entry = measured.get(widget.id) ?? { height: 0, frames: 0 }
    return {
      toolName: widget.toolName,
      // A single run cannot classify on its own; `compare-f5.mjs` diffs the two.
      verdict: entry.frames > 0 ? 'empty' : 'error',
      handshake: entry.frames > 0,
      height: entry.height,
      baselineHeight: 0,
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
