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
import { app, BrowserWindow, ipcMain, protocol } from 'electron'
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

app.whenReady().then(() => {
  assertConfiguredHardening()
  registerHardeningReportChannel()

  const win = createDashboardWindow()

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
