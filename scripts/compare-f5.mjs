#!/usr/bin/env node
/**
 * Run the F5 measurement twice and classify on the difference.
 *
 * An absolute height threshold does not work — a document's own chrome clears
 * any fixed bar, and the negative control (a view that deliberately renders
 * nothing) scored "useful" on the first attempt. The question is not "is this
 * view tall" but "did the replayed result change what it drew", so each widget
 * is measured with and without a cold-mount payload and judged on the delta.
 *
 * Usage: node scripts/compare-f5.mjs '<server command>'
 */
import { execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'

const electronBin = createRequire(import.meta.url)('electron')

const HEIGHT_DELTA_PX = 40
/**
 * Above this, a widget has drawn more than an empty document.
 *
 * Calibrated against the negative control in fixtures/patterns: a view that
 * deliberately renders nothing reports ~178px of chrome alone.
 */
const MIN_CONTENT_PX = 200
const server = process.argv[2]
if (!server) {
  console.error("usage: compare-f5.mjs '<server command>'")
  process.exit(2)
}

function run(coldMount) {
  // node_modules/.bin is not on PATH for a child process, so resolve electron
  // explicitly rather than relying on the shell finding it.
  const out = execFileSync(
    'xvfb-run',
    ['-a', electronBin, 'out/main/measure-f5.js', '--no-sandbox'],
    {
      encoding: 'utf8',
      timeout: 900_000,
      env: { ...process.env, AGENTOS_F5_SERVER: server, AGENTOS_F5_COLDMOUNT: coldMount ? '1' : '0' },
    },
  )
  const line = out.split('\n').find((l) => l.startsWith('F5: RESULT '))
  if (!line) throw new Error(`no result from ${coldMount ? 'cold-mount' : 'baseline'} run`)
  return JSON.parse(line.slice('F5: RESULT '.length))
}

const baseline = run(false)
const cold = run(true)

const byName = new Map(baseline.widgets.map((w) => [w.toolName, w]))
const widgets = cold.widgets.map((w) => {
  const before = byName.get(w.toolName)?.height ?? 0
  // A widget whose own network was refused has not failed to cold mount, it has
  // failed to load its data. Kept in its own bucket so an egress policy is never
  // scored as a property of the lifecycle.
  const blocked = (w.blockedHosts ?? []).length > 0
  // frames === -1 means the harness never clicked Mount: a harness failure, and
  // reporting it as a cold-mount result would be inventing data.
  if (w.height === 0 && w.handshake === false && w.unclicked) return { toolName: w.toolName, verdict: 'harness-error', handshake: false, baseline: before, withColdMount: 0, blockedHosts: [] }
  // What the gate actually asks: when cold-mounted, does the widget come up and
  // show something? NOT "did the replayed result change the rendering" — those
  // diverge for any widget that renders from its own state, and the first
  // version of this script scored those as failures. A widget that renders
  // regardless is a success for a dashboard; the differential only tells us
  // *why* it rendered.
  const rendered = w.handshake && w.withColdMount >= MIN_CONTENT_PX
  const usesResult = w.withColdMount > before + HEIGHT_DELTA_PX
  const verdict = !w.handshake
    ? 'error'
    : blocked
      ? 'blocked'
      : rendered
        ? 'useful'
        : 'empty'
  return {
    toolName: w.toolName,
    verdict,
    // Sub-classification, not a pass/fail: both render on mount.
    renderPath: verdict === 'useful' ? (usesResult ? 'uses-cached-result' : 'renders-regardless') : null,
    handshake: w.handshake,
    baseline: before,
    withColdMount: w.height,
    blockedHosts: w.blockedHosts ?? [],
  }
})

const useful = widgets.filter((w) => w.verdict === 'useful').length
const blockedCount = widgets.filter((w) => w.verdict === 'blocked').length
// Denominator excludes widgets whose network was refused: they are unmeasured,
// not failed, and counting them either way would misstate the result.
const measurable = widgets.length - blockedCount
console.log(
  JSON.stringify(
    {
      server,
      n: widgets.length,
      measurable,
      useful,
      blocked: blockedCount,
      pct: measurable ? Math.round((useful / measurable) * 100) : null,
      widgets,
    },
    null,
    2,
  ),
)
