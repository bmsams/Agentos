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
      timeout: 300_000,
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
  const verdict = !w.handshake
    ? 'error'
    : w.height > before + HEIGHT_DELTA_PX
      ? 'useful'
      : 'empty'
  return { toolName: w.toolName, verdict, handshake: w.handshake, baseline: before, withColdMount: w.height }
})

const useful = widgets.filter((w) => w.verdict === 'useful').length
const n = widgets.length
console.log(
  JSON.stringify(
    { server, n, useful, pct: n ? Math.round((useful / n) * 100) : null, widgets },
    null,
    2,
  ),
)
