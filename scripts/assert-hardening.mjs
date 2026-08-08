#!/usr/bin/env node
/**
 * Static hardening assertions (F11, F24).
 *
 * The boot-time self-check in `security/preflight.ts` only protects users who
 * actually boot the build. This script makes the same guarantees a CI gate, so
 * a change that weakens the sandbox fails on the pull request that introduces
 * it rather than in someone's install.
 *
 * Comments are stripped before matching. Several of these strings appear
 * legitimately in prose explaining why we do not use them, and a check that
 * cannot tell a warning from a regression trains people to ignore it.
 */
import { readFileSync, readdirSync, statSync } from 'node:fs'
import { join, extname } from 'node:path'

const SRC = 'src'
const failures = []

function walk(dir) {
  const out = []
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry)
    if (statSync(full).isDirectory()) out.push(...walk(full))
    else if (['.ts', '.tsx'].includes(extname(full))) out.push(full)
  }
  return out
}

/** Remove block and line comments so prose cannot trip a check. */
function stripComments(source) {
  return source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1')
}

const files = walk(SRC).map((path) => ({ path, code: stripComments(readFileSync(path, 'utf8')) }))

// --- 1. The required renderer configuration is still present -----------------
const mainEntry = files.find((f) => f.path === join('src', 'main', 'index.ts'))
if (!mainEntry) {
  failures.push('src/main/index.ts not found — the hardening check cannot verify the window config')
} else {
  const required = [
    ['sandbox', /sandbox:\s*true/],
    ['contextIsolation', /contextIsolation:\s*true/],
    ['nodeIntegration', /nodeIntegration:\s*false/],
    ['nodeIntegrationInSubFrames', /nodeIntegrationInSubFrames:\s*false/],
    ['webSecurity', /webSecurity:\s*true/],
    ['webviewTag', /webviewTag:\s*false/],
  ]
  for (const [name, pattern] of required) {
    if (!pattern.test(mainEntry.code)) {
      failures.push(`src/main/index.ts no longer sets ${name} to its required value`)
    }
  }

  // Both sides of the check must still be wired: the configured-config
  // assertion, and the channel the renderer reports its observed state on.
  if (!/recordConfiguredVerdict/.test(mainEntry.code)) {
    failures.push('src/main/index.ts no longer asserts the configured hardening at boot')
  }
  if (!/recordObservedVerdict/.test(mainEntry.code)) {
    failures.push('src/main/index.ts no longer accepts the renderer hardening report')
  }
}

const preload = files.find((f) => f.path === join('src', 'preload', 'index.ts'))
if (!preload) {
  failures.push('src/preload/index.ts not found — the renderer cannot report its hardening state')
} else if (!/host:hardening-report/.test(preload.code)) {
  failures.push('src/preload/index.ts no longer reports its hardening state to main')
}

// --- 2. Settings that must appear nowhere in source --------------------------
const BANNED = [
  {
    pattern: /bypassCSP/,
    why: 'bypassCSP on the app:// scheme would make the entire CSP synthesis path decorative (F1, F16)',
  },
  {
    pattern: /allow-same-origin/,
    why: 'a widget iframe with allow-same-origin gets a real origin, defeating the containment the sandbox provides (F24)',
  },
  {
    pattern: /webSecurity:\s*false/,
    why: 'disabling web security disables the CSP enforcement F1/F16/F17 depend on',
  },
  {
    pattern: /nodeIntegration(InSubFrames|InWorker)?:\s*true/,
    why: 'Node in a renderer or subframe makes every other control decorative',
  },
  {
    pattern: /contextIsolation:\s*false/,
    why: 'without context isolation, page script shares a world with the preload',
  },
]

for (const { path, code } of files) {
  for (const { pattern, why } of BANNED) {
    if (pattern.test(code)) failures.push(`${path}: ${pattern.source} is banned — ${why}`)
  }
}

// --- Report ------------------------------------------------------------------
if (failures.length > 0) {
  console.error('Hardening assertions FAILED:\n')
  for (const f of failures) console.error(`  - ${f}`)
  console.error('')
  process.exit(1)
}

console.log(`Hardening assertions passed (${files.length} source files checked).`)
