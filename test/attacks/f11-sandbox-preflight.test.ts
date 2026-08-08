/**
 * F11 — the sandbox story must be enforced, not documented.
 *
 * The review recorded F11 as CONCEDE-UNVERIFIED: the Electron configuration in
 * the design was right, but a doc that says "mandatory" enforces nothing. These
 * tests exercise the enforcement artifact — both that a bad config is caught,
 * and that an *unrun* check is treated exactly like a failed one, so that
 * forgetting to wire the preflight cannot quietly open the sandbox.
 */
import { describe, it, expect, beforeEach } from 'vitest'
import {
  evaluateHardening,
  evaluateObservedRenderer,
  recordConfiguredVerdict,
  recordObservedVerdict,
  resetHardeningVerdict,
  assertWidgetFramesAllowed,
  isHardeningVerified,
  type InspectedWebPreferences,
  type ObservedRendererState,
} from '../../src/main/security/preflight.js'

const OBSERVED_GOOD: ObservedRendererState = {
  sandboxed: true,
  contextIsolated: true,
  nodeReachable: false,
}

/** Put the latch in the fully-verified state. */
function verifyBothSides(): void {
  recordConfiguredVerdict(evaluateHardening(GOOD))
  recordObservedVerdict(evaluateObservedRenderer(OBSERVED_GOOD))
}

const GOOD: InspectedWebPreferences = {
  sandbox: true,
  contextIsolation: true,
  nodeIntegration: false,
  nodeIntegrationInSubFrames: false,
  webSecurity: true,
}

beforeEach(() => resetHardeningVerdict())

describe('F11: the required configuration passes', () => {
  it('accepts the hardened config', () => {
    expect(evaluateHardening(GOOD).ok).toBe(true)
  })

  it('treats absent optional flags as their safe defaults', () => {
    // Electron defaults nodeIntegration to false; an unset value must not be
    // reported as a violation, or every boot would fail.
    expect(evaluateHardening({ sandbox: true, contextIsolation: true }).ok).toBe(true)
  })
})

describe('F11: each unsafe setting is caught', () => {
  it.each<[keyof InspectedWebPreferences, unknown]>([
    ['sandbox', false],
    ['contextIsolation', false],
    ['nodeIntegration', true],
    ['nodeIntegrationInSubFrames', true],
    ['nodeIntegrationInWorker', true],
    ['webSecurity', false],
    ['allowRunningInsecureContent', true],
    ['experimentalFeatures', true],
    ['webviewTag', true],
  ])('rejects %s = %s', (setting, value) => {
    const result = evaluateHardening({ ...GOOD, [setting]: value })
    expect(result.ok).toBe(false)
    expect(result.violations.map((v) => v.setting)).toContain(setting)
  })

  it('reports every violation at once rather than the first', () => {
    const result = evaluateHardening({ sandbox: false, contextIsolation: false, nodeIntegration: true })
    expect(result.violations.length).toBeGreaterThanOrEqual(3)
  })

  it('explains why each setting matters, for the crash message', () => {
    const result = evaluateHardening({ ...GOOD, sandbox: false })
    expect(result.violations[0]?.rationale).toBeTruthy()
  })
})

describe('F11: the renderer must prove what it actually got', () => {
  it('accepts a correctly hardened context', () => {
    expect(evaluateObservedRenderer(OBSERVED_GOOD).ok).toBe(true)
  })

  it.each<[keyof ObservedRendererState, boolean]>([
    ['sandboxed', false],
    ['contextIsolated', false],
    ['nodeReachable', true],
  ])('rejects a renderer reporting %s = %s', (field, value) => {
    const result = evaluateObservedRenderer({ ...OBSERVED_GOOD, [field]: value })
    expect(result.ok).toBe(false)
  })

  it('catches a renderer that is unhardened despite a correct config', () => {
    // The case the two-sided check exists for: we asked for the right thing
    // and did not get it. A one-sided check that only reads back our own
    // literal would call this a pass.
    recordConfiguredVerdict(evaluateHardening(GOOD))
    recordObservedVerdict(evaluateObservedRenderer({ ...OBSERVED_GOOD, sandboxed: false }))

    expect(isHardeningVerified()).toBe(false)
    expect(() => assertWidgetFramesAllowed()).toThrow(/process\.sandboxed/)
  })
})

describe('F11: the latch gates widget frames', () => {
  it('refuses widget frames when neither check has run', () => {
    expect(isHardeningVerified()).toBe(false)
    expect(() => assertWidgetFramesAllowed()).toThrow(/has not run/)
  })

  it('refuses widget frames while the renderer report is still outstanding', () => {
    // The window between window creation and the report arriving is closed,
    // not treated optimistically.
    recordConfiguredVerdict(evaluateHardening(GOOD))
    expect(isHardeningVerified()).toBe(false)
    expect(() => assertWidgetFramesAllowed()).toThrow(/has not yet reported/)
  })

  it('refuses widget frames when the configured check failed', () => {
    recordConfiguredVerdict(evaluateHardening({ ...GOOD, sandbox: false }))
    recordObservedVerdict(evaluateObservedRenderer(OBSERVED_GOOD))
    expect(() => assertWidgetFramesAllowed()).toThrow(/Refusing to create a widget frame/)
  })

  it('names the offending setting in the failure, so the fix is obvious', () => {
    recordConfiguredVerdict(evaluateHardening({ ...GOOD, contextIsolation: false }))
    recordObservedVerdict(evaluateObservedRenderer(OBSERVED_GOOD))
    expect(() => assertWidgetFramesAllowed()).toThrow(/contextIsolation/)
  })

  it('allows widget frames only once both sides pass', () => {
    verifyBothSides()
    expect(isHardeningVerified()).toBe(true)
    expect(() => assertWidgetFramesAllowed()).not.toThrow()
  })
})
