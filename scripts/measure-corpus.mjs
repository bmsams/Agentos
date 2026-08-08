#!/usr/bin/env node
/**
 * Run the F5 measurement across a corpus of published MCP Apps servers.
 *
 * The official examples are HTTP servers on localhost, not stdio — a fact that
 * invalidated the first version of this tooling entirely and is worth stating
 * where someone will read it. Each is started on its own port, measured, and
 * stopped.
 *
 * Usage: node scripts/measure-corpus.mjs <dir-with-node_modules/.bin>
 */
import { spawn, execFileSync } from 'node:child_process'
import { createRequire } from 'node:module'
import { join } from 'node:path'

const electronBin = createRequire(import.meta.url)('electron')
const binDir = process.argv[2]
if (!binDir) {
  console.error('usage: measure-corpus.mjs <dir containing node_modules/.bin>')
  process.exit(2)
}

const SERVERS = [
  'mcp-server-basic-react',
  'mcp-server-basic-vanillajs',
  'mcp-server-basic-vue',
  'mcp-server-basic-svelte',
  'mcp-server-debug',
  'mcp-shadertoy-server',
  'mcp-threejs-server',
  'mcp-system-monitor-server',
]

const wait = (ms) => new Promise((r) => setTimeout(r, ms))

async function startServer(bin, port) {
  const child = spawn(join(binDir, bin), [], {
    env: { ...process.env, PORT: String(port) },
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  let ready = false
  child.stdout.on('data', (d) => {
    if (String(d).includes('listening')) ready = true
  })
  const deadline = Date.now() + 20_000
  while (!ready && Date.now() < deadline) await wait(250)
  return { child, ready }
}

function measure(url) {
  const out = execFileSync('node', ['scripts/compare-f5.mjs', url], {
    encoding: 'utf8',
    timeout: 900_000,
  })
  return JSON.parse(out.slice(out.indexOf('{')))
}

const results = []
let port = 3100

for (const bin of SERVERS) {
  port += 1
  process.stderr.write(`\n=== ${bin} on ${port}\n`)
  const { child, ready } = await startServer(bin, port)
  if (!ready) {
    results.push({ server: bin, error: 'server did not start' })
    child.kill('SIGKILL')
    continue
  }
  try {
    results.push({ server: bin, ...measure(`http://localhost:${port}/mcp`) })
  } catch (error) {
    results.push({ server: bin, error: String(error).slice(0, 200) })
  } finally {
    child.kill('SIGKILL')
    await wait(500)
  }
}

// Blocked widgets are excluded from the denominator: their own network was
// refused, which makes them unmeasured rather than failed.
const all = results.flatMap((r) => (r.widgets ?? []).map((w) => ({ server: r.server, ...w })))
const blocked = all.filter((w) => w.verdict === 'blocked')
const measurable = all.filter((w) => w.verdict !== 'blocked' && w.verdict !== 'harness-error')
const useful = measurable.filter((w) => w.verdict === 'useful')

console.log(
  JSON.stringify(
    {
      servers: results.length,
      widgets: all.length,
      measurable: measurable.length,
      useful: useful.length,
      blocked: blocked.length,
      pct: measurable.length ? Math.round((useful.length / measurable.length) * 100) : null,
      perServer: results.map((r) => ({
        server: r.server,
        error: r.error,
        widgets: (r.widgets ?? []).map((w) => ({
          tool: w.toolName,
          verdict: w.verdict,
          baseline: w.baseline,
          cold: w.withColdMount,
        })),
      })),
    },
    null,
    2,
  ),
)
