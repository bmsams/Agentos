/**
 * Main process entry point — the MCP host.
 *
 * Boot order is deliberate:
 *   1. Register the `app://` scheme as privileged. This must happen before the
 *      app is ready, so it precedes everything else.
 *   2. Create the dashboard window with the hardened configuration.
 *   3. Read the preferences *back* and run the hardening self-check (F11).
 *      Widget frames refuse to exist until this has passed.
 */
import { app, BrowserWindow, dialog, ipcMain, protocol, safeStorage, shell } from 'electron'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'
import {
  evaluateHardening,
  evaluateObservedRenderer,
  recordConfiguredVerdict,
  recordObservedVerdict,
  isHardeningVerified,
  formatViolations,
  type ObservedRendererState,
} from './security/preflight.js'
import { registerAppProtocol } from './protocol/appProtocol.js'
import { createHost, type Host } from './host.js'
import type { HostActions } from './bridge/router.js'
import type { MountRecord } from './bridge/mounts.js'

const __dirname = dirname(fileURLToPath(import.meta.url))

/** Boot, report the hardening verdict, exit. Used by CI and the smoke script. */
const SMOKE = process.env.AGENTOS_SMOKE === '1'

/**
 * `app://` carries widget documents with real CSP response headers (F1).
 *
 * `bypassCSP` is conspicuously absent and must stay that way — it would make
 * the entire header-synthesis path decorative. `standard` gives the scheme
 * ordinary URL semantics; `secure` keeps it out of mixed-content downgrades.
 */
protocol.registerSchemesAsPrivileged([
  {
    scheme: 'app',
    privileges: {
      standard: true,
      secure: true,
      supportFetchAPI: true,
      corsEnabled: false,
      stream: true,
    },
  },
])

const REQUIRED_WEB_PREFERENCES = {
  sandbox: true,
  contextIsolation: true,
  nodeIntegration: false,
  nodeIntegrationInSubFrames: false,
  webSecurity: true,
  webviewTag: false,
} as const

function createDashboardWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1440,
    height: 900,
    show: false,
    title: 'MCP Dashboard',
    webPreferences: {
      ...REQUIRED_WEB_PREFERENCES,
      preload: join(__dirname, '../preload/index.js'),
    },
  })

  // Nothing in this app opens a new window. Widgets certainly do not.
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }))

  // Belt and braces: webviewTag is already false, so this should never fire.
  win.webContents.on('will-attach-webview', (event) => event.preventDefault())

  return win
}

/**
 * Side one: assert the configuration we asked Electron for.
 *
 * This catches a regression in our own literal — someone flipping a flag while
 * debugging and not flipping it back. It cannot catch Electron applying
 * something different, which is what the renderer's report below is for.
 */
function assertConfiguredHardening(): void {
  const result = evaluateHardening(REQUIRED_WEB_PREFERENCES)
  recordConfiguredVerdict(result)

  if (!result.ok) {
    // Loud and fatal. A host that cannot contain widgets should not run: a
    // degraded-but-running host is how "we'll fix the sandbox later" becomes
    // permanent.
    console.error(formatViolations(result.violations))
    throw new Error('Configured hardening check failed; refusing to start.')
  }
}

/**
 * Side two: accept the renderer's report on what it actually received.
 *
 * Until this arrives, `assertWidgetFramesAllowed()` refuses — so the window
 * between window creation and the report is closed rather than optimistic.
 */
function registerHardeningReportChannel(): void {
  ipcMain.handle('host:hardening-report', (_event, observed: ObservedRendererState) => {
    const result = evaluateObservedRenderer(observed)
    recordObservedVerdict(result)

    if (!result.ok) {
      console.error(formatViolations(result.violations))
      if (SMOKE) {
        console.log(`SMOKE: hardening FAILED ${JSON.stringify(observed)}`)
        app.exit(1)
      }
      throw new Error('Renderer reported an unhardened context; refusing to mount widgets.')
    }

    if (SMOKE) {
      // Prove the whole boot path ran, including the renderer's report and the
      // latch that gates widget frames on it. Asserting on silence is not a test.
      console.log(`SMOKE: hardening OK ${JSON.stringify(observed)}`)
      console.log(`SMOKE: widgetFramesAllowed=${isHardeningVerified()}`)
      app.exit(0)
    }
    return { ok: true }
  })
}

/**
 * Confirmations that must be host-owned.
 *
 * These live here rather than in the router because they are the moments a
 * widget's request becomes an effect on the user's machine, and they need real
 * host chrome. `checkOpenLink` has already resolved and validated the URL; what
 * is shown is what will open.
 */
function createHostActions(getWindow: () => BrowserWindow | null): HostActions {
  const confirm = async (message: string, detail: string): Promise<boolean> => {
    const win = getWindow()
    const options = {
      type: 'question' as const,
      buttons: ['Cancel', 'Continue'],
      defaultId: 0,
      cancelId: 0,
      message,
      detail,
      noLink: true,
    }
    const { response } = win
      ? await dialog.showMessageBox(win, options)
      : await dialog.showMessageBox(options)
    return response === 1
  }

  return {
    async confirmAndOpenLink(url: string, mount: MountRecord): Promise<boolean> {
      const ok = await confirm('Open this link?', `A widget wants to open:\n\n${url}\n\nWidget: ${mount.widgetId}`)
      if (ok) await shell.openExternal(url)
      return ok
    },

    async confirmAndDownload(embedded, _contents, mount): Promise<boolean> {
      const summary = embedded.map((e) => `${e.mimeType} (${e.bytes} bytes)`).join('\n')
      // Writing the file is P4 work; the confirmation gate exists now so the
      // path is never added without one.
      return confirm('Save this file?', `A widget wants to save:\n\n${summary}\n\nWidget: ${mount.widgetId}`)
    },

    async setDisplayMode(mount, mode, requiresHostBanner): Promise<void> {
      // The banner and dialog-queueing are renderer concerns (F19); main
      // forwards the decision and the renderer owns the chrome.
      getWindow()?.webContents.send('host:event', {
        type: 'display-mode',
        widgetId: mount.widgetId,
        mode,
        requiresHostBanner,
      })
    },

    async deliverMessage(mount, params): Promise<void> {
      getWindow()?.webContents.send('host:event', {
        type: 'widget-message',
        widgetId: mount.widgetId,
        serverId: mount.serverId,
        params,
      })
    },
  }
}

/**
 * Reduce a CSP violation report to the parts worth recording.
 *
 * The report body is attacker-influenced — `blocked-uri` is whatever the widget
 * tried to reach — so it is summarized to a directive plus an origin rather
 * than stored verbatim. A full URL here would put attacker-chosen text into the
 * audit log and, later, into the audit viewer (F8, F12).
 */
function summarizeCspReport(report: unknown): Record<string, string> {
  const body = (report as { 'csp-report'?: Record<string, unknown> })?.['csp-report'] ?? report
  const get = (key: string): string => {
    const value = (body as Record<string, unknown>)?.[key]
    return typeof value === 'string' ? value : ''
  }

  let blockedOrigin = 'unknown'
  const blocked = get('blocked-uri')
  if (blocked) {
    try {
      blockedOrigin = new URL(blocked).origin
    } catch {
      // Keywords like "inline" and "eval" are not URLs; keep the short ones.
      blockedOrigin = blocked.slice(0, 32)
    }
  }

  return { directive: get('effective-directive') || get('violated-directive'), blockedOrigin }
}

let host: Host | null = null

/**
 * IPC surface. Every handler that touches a widget goes through the router,
 * which re-resolves the mount token — the renderer's word for who it is is
 * never taken.
 */
function registerIpc(getWindow: () => BrowserWindow | null): void {
  ipcMain.handle('bridge:request', async (_event, token: unknown, frame: unknown) => {
    if (!host) return { ok: false, error: { code: -32603, message: 'host not ready' } }
    return host.router.handle(token, frame)
  })

  ipcMain.handle('servers:list', () => {
    if (!host) return { servers: [], vaultUnavailableReason: 'host not ready' }
    return {
      servers: host.store.listServers(),
      vaultUnavailableReason: host.vaultUnavailableReason,
    }
  })

  ipcMain.handle('dashboard:list', () => {
    void getWindow()
    return { dashboards: [] }
  })
}

app.whenReady().then(() => {
  assertConfiguredHardening()
  registerHardeningReportChannel()

  let mainWindow: BrowserWindow | null = null
  const getWindow = (): BrowserWindow | null => mainWindow

  host = createHost({
    userDataPath: app.getPath('userData'),
    safeStorage,
    actions: createHostActions(getWindow),
  })

  if (host.vaultUnavailableReason) {
    // Not fatal: the shell and audit viewer still work. But no server will
    // start, because starting one would mean weakening F7 and F4 to do it.
    console.error(`Vault unavailable — servers will not start.\n  ${host.vaultUnavailableReason}`)
  }

  // Widget documents with real CSP response headers (F1). Violations are POSTed
  // back to app://csp-report, which is what makes "the fetch must fail"
  // observable rather than merely asserted.
  registerAppProtocol(protocol, host.store, (report) => {
    host?.store.appendAudit({
      direction: 'app->host',
      method: 'csp-violation',
      paramsRedacted: JSON.stringify(summarizeCspReport(report)),
      outcome: 'denied',
    })
  })

  registerIpc(getWindow)

  const win = createDashboardWindow()
  mainWindow = win

  if (process.env.ELECTRON_RENDERER_URL) {
    void win.loadURL(process.env.ELECTRON_RENDERER_URL)
  } else {
    void win.loadFile(join(__dirname, '../renderer/index.html'))
  }

  win.once('ready-to-show', () => win.show())

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      const next = createDashboardWindow()
      void next.loadFile(join(__dirname, '../renderer/index.html'))
      next.once('ready-to-show', () => next.show())
    }
  })
})

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit()
})
