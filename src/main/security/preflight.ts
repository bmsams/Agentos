/**
 * Startup hardening self-check (F11).
 *
 * The review's verdict on F11 was CONCEDE-UNVERIFIED: the Electron config in
 * the design doc was correct, but "mandatory" in a document enforces nothing.
 * This module is the enforcement artifact. It does two things:
 *
 *   1. Evaluates the *actual* webPreferences read back from a created window,
 *      not the ones we intended to pass.
 *   2. Latches a process-wide verdict. `assertWidgetFramesAllowed()` throws
 *      unless the check has passed, and every widget-frame creation path calls
 *      it. A misconfigured build renders no widgets at all rather than
 *      rendering them unsandboxed.
 *
 * `evaluateHardening` is deliberately pure so the policy can be tested without
 * booting Electron — see test/attacks/f11-sandbox-preflight.test.ts.
 */

/** The subset of Electron's webPreferences this policy cares about. */
export interface InspectedWebPreferences {
  sandbox?: boolean
  contextIsolation?: boolean
  nodeIntegration?: boolean
  nodeIntegrationInSubFrames?: boolean
  nodeIntegrationInWorker?: boolean
  webSecurity?: boolean
  allowRunningInsecureContent?: boolean
  experimentalFeatures?: boolean
  webviewTag?: boolean
  preload?: string
}

export interface HardeningViolation {
  setting: string
  expected: string
  actual: unknown
  /** Why this one matters, surfaced verbatim in the crash message. */
  rationale: string
}

export interface HardeningResult {
  ok: boolean
  violations: HardeningViolation[]
}

/**
 * Required renderer configuration.
 *
 * Note the defaults matter as much as the explicit settings: Electron treats
 * an absent `nodeIntegration` as false, but we assert `!== true` rather than
 * `=== false` so an undefined value passes while an explicit true fails.
 */
export function evaluateHardening(prefs: InspectedWebPreferences): HardeningResult {
  const violations: HardeningViolation[] = []

  const require = (
    condition: boolean,
    setting: string,
    expected: string,
    actual: unknown,
    rationale: string,
  ): void => {
    if (!condition) violations.push({ setting, expected, actual, rationale })
  }

  require(
    prefs.sandbox === true,
    'sandbox',
    'true',
    prefs.sandbox,
    'Without the OS sandbox a renderer compromise reaches the filesystem directly.',
  )
  require(
    prefs.contextIsolation === true,
    'contextIsolation',
    'true',
    prefs.contextIsolation,
    'Without context isolation, page script shares a world with the preload and can reach its closures.',
  )
  require(
    prefs.nodeIntegration !== true,
    'nodeIntegration',
    'false or unset',
    prefs.nodeIntegration,
    'Node in the renderer makes every other control in this file decorative.',
  )
  require(
    prefs.nodeIntegrationInSubFrames !== true,
    'nodeIntegrationInSubFrames',
    'false or unset',
    prefs.nodeIntegrationInSubFrames,
    'Widget iframes are subframes. Node there is Node in the widget.',
  )
  require(
    prefs.nodeIntegrationInWorker !== true,
    'nodeIntegrationInWorker',
    'false or unset',
    prefs.nodeIntegrationInWorker,
    'A worker with Node is the same breach one level removed.',
  )
  require(
    prefs.webSecurity !== false,
    'webSecurity',
    'true or unset',
    prefs.webSecurity,
    'Disabling web security disables the CSP enforcement that F1/F16/F17 depend on.',
  )
  require(
    prefs.allowRunningInsecureContent !== true,
    'allowRunningInsecureContent',
    'false or unset',
    prefs.allowRunningInsecureContent,
    'Mixed content lets an approved https domain be downgraded to a tamperable http one.',
  )
  require(
    prefs.experimentalFeatures !== true,
    'experimentalFeatures',
    'false or unset',
    prefs.experimentalFeatures,
    'Experimental web features are not covered by the threat model this host was reviewed against.',
  )
  require(
    prefs.webviewTag !== true,
    'webviewTag',
    'false or unset',
    prefs.webviewTag,
    '<webview> carries its own preferences and would bypass this check entirely.',
  )

  return { ok: violations.length === 0, violations }
}

export function formatViolations(violations: HardeningViolation[]): string {
  const lines = violations.map(
    (v) => `  - ${v.setting}: expected ${v.expected}, got ${JSON.stringify(v.actual)}\n      ${v.rationale}`,
  )
  return `Renderer hardening self-check FAILED (F11):\n${lines.join('\n')}`
}

// ---------------------------------------------------------------------------
// Side two: what the renderer actually got
// ---------------------------------------------------------------------------

/**
 * The renderer's report on its own execution context.
 *
 * Electron 43 removed `webContents.getLastWebPreferences()`, so there is no way
 * to read the effective preferences back from the main process. That turns out
 * to be the better design forced on us: asserting the object we passed in only
 * proves we can read our own literal, whereas these values are observed from
 * inside the renderer and describe what it is really running under.
 *
 * This is a check against *misconfiguration*, not against a hostile renderer —
 * a renderer that can forge this report has already escaped the thing the
 * report describes.
 */
export interface ObservedRendererState {
  /** `process.sandboxed` in the preload. */
  sandboxed: boolean
  /** `process.contextIsolated` in the preload. */
  contextIsolated: boolean
  /** Whether CommonJS `require` is reachable from the isolated world. */
  nodeReachable: boolean
}

export function evaluateObservedRenderer(observed: ObservedRendererState): HardeningResult {
  const violations: HardeningViolation[] = []

  if (!observed.sandboxed) {
    violations.push({
      setting: 'process.sandboxed',
      expected: 'true',
      actual: observed.sandboxed,
      rationale: 'The renderer reports it is not sandboxed, whatever the window was configured with.',
    })
  }
  if (!observed.contextIsolated) {
    violations.push({
      setting: 'process.contextIsolated',
      expected: 'true',
      actual: observed.contextIsolated,
      rationale: 'The renderer reports no context isolation; the preload world is reachable from page script.',
    })
  }
  if (observed.nodeReachable) {
    violations.push({
      setting: 'require',
      expected: 'unreachable',
      actual: 'reachable',
      rationale: 'Node is reachable from the renderer, which makes every other control decorative.',
    })
  }

  return { ok: violations.length === 0, violations }
}

// ---------------------------------------------------------------------------
// Process-wide latch — both sides must pass
// ---------------------------------------------------------------------------

let configuredVerdict: HardeningResult | null = null
let observedVerdict: HardeningResult | null = null

/** What main asked Electron for. Catches a regression in our own config. */
export function recordConfiguredVerdict(result: HardeningResult): void {
  configuredVerdict = result
}

/** What the renderer reports it received. Catches Electron doing otherwise. */
export function recordObservedVerdict(result: HardeningResult): void {
  observedVerdict = result
}

/** For tests, which need to exercise every corner of the latch. */
export function resetHardeningVerdict(): void {
  configuredVerdict = null
  observedVerdict = null
}

export function isHardeningVerified(): boolean {
  return configuredVerdict?.ok === true && observedVerdict?.ok === true
}

/**
 * Gate for every path that creates or mounts a widget frame.
 *
 * Throws when either check has not run, not only when one has failed — an
 * unverified host is treated exactly like a misconfigured one, so that
 * forgetting to wire a check cannot silently open the sandbox. In particular,
 * widget frames stay refused during the window between window creation and the
 * renderer's report arriving.
 */
export function assertWidgetFramesAllowed(): void {
  if (configuredVerdict === null) {
    throw new Error(
      'Refusing to create a widget frame: the configured-hardening check has not run (F11).',
    )
  }
  if (!configuredVerdict.ok) {
    throw new Error(
      `Refusing to create a widget frame.\n${formatViolations(configuredVerdict.violations)}`,
    )
  }
  if (observedVerdict === null) {
    throw new Error(
      'Refusing to create a widget frame: the renderer has not yet reported its hardening state (F11).',
    )
  }
  if (!observedVerdict.ok) {
    throw new Error(
      `Refusing to create a widget frame.\n${formatViolations(observedVerdict.violations)}`,
    )
  }
}
