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
// Process-wide latch
// ---------------------------------------------------------------------------

let verdict: HardeningResult | null = null

/** Records the result of the boot-time check. Called once, from main. */
export function recordHardeningVerdict(result: HardeningResult): void {
  verdict = result
}

/** For tests, which need to exercise both sides of the latch. */
export function resetHardeningVerdict(): void {
  verdict = null
}

export function isHardeningVerified(): boolean {
  return verdict?.ok === true
}

/**
 * Gate for every path that creates or mounts a widget frame.
 *
 * Throws when the check has not run, not only when it has failed — an
 * unverified host is treated exactly like a misconfigured one, so that
 * forgetting to wire the check cannot silently open the sandbox.
 */
export function assertWidgetFramesAllowed(): void {
  if (verdict === null) {
    throw new Error(
      'Refusing to create a widget frame: renderer hardening self-check has not run (F11).',
    )
  }
  if (!verdict.ok) {
    throw new Error(`Refusing to create a widget frame.\n${formatViolations(verdict.violations)}`)
  }
}
