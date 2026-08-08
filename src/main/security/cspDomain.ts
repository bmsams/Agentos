/**
 * CSP source validation (F16 — Critical).
 *
 * `_meta.ui.csp.*Domains` are strings chosen by the server author, and they end
 * up inside a `Content-Security-Policy` *response header*. That is the exact
 * shape of Electron advisory GHSA-4p4r-m79c-wq3v (header injection via custom
 * protocol handlers). A single `\r\n` or `;` in a declared domain lets a server
 * rewrite the whole policy — which would defeat F1 and F2 at once, since both
 * of those mitigations are ultimately "the header says so".
 *
 * The rule this module enforces: **a server-supplied string never reaches a
 * header.** Every entry is parsed into components, validated, and then a fresh
 * string is built from those components. Anything that does not parse cleanly
 * is dropped and reported, never passed through and never "sanitized in place".
 */

/** Hard caps, so a server cannot make the header enormous. */
const MAX_SOURCE_LENGTH = 255
const MAX_SOURCES_PER_DIRECTIVE = 32

/**
 * Characters permitted in a raw declaration, before structural parsing.
 *
 * This is an allowlist rather than a denylist of dangerous characters: CR, LF,
 * `;`, `,`, space, quotes and backslashes are all excluded by construction
 * rather than by remembering to list them.
 */
const SAFE_CHARS = /^[A-Za-z0-9.\-*:/[\]]+$/

const LABEL = /^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$/

export type CspSourceRejection = { raw: string; reason: string }

export type ParseResult =
  | { ok: true; value: string }
  | { ok: false; reason: string }

/** Schemes a widget may be granted. `http:` is refused — see below. */
const ALLOWED_SCHEMES = new Set(['https', 'wss'])

function isIpLiteral(host: string): boolean {
  if (host.startsWith('[')) return true // IPv6 literal
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host)
}

/**
 * Parse one declared domain into a canonical CSP source expression.
 *
 * Accepted: `https://example.com`, `wss://example.com:8443`,
 * `https://*.example.com`, and a bare `example.com` (normalized to https).
 */
export function parseCspSource(raw: unknown): ParseResult {
  if (typeof raw !== 'string') return { ok: false, reason: 'not a string' }
  if (raw.length === 0) return { ok: false, reason: 'empty' }
  if (raw.length > MAX_SOURCE_LENGTH) return { ok: false, reason: 'too long' }
  if (!SAFE_CHARS.test(raw)) {
    return { ok: false, reason: 'contains characters not allowed in a CSP source' }
  }

  // Reject CSP keywords outright. Quoted keywords are already excluded by
  // SAFE_CHARS, but a bare `*` or a scheme-source like `data:` would slip
  // through the character check while being far broader than a domain grant.
  if (raw === '*') return { ok: false, reason: 'wildcard-all is never granted' }
  if (/^(data|blob|filesystem|javascript):/i.test(raw)) {
    return { ok: false, reason: 'scheme-source is not a domain' }
  }

  let scheme = 'https'
  let rest = raw

  const schemeMatch = /^([A-Za-z][A-Za-z0-9+.-]*):\/\//.exec(raw)
  if (schemeMatch) {
    scheme = schemeMatch[1]!.toLowerCase()
    rest = raw.slice(schemeMatch[0].length)
    if (!ALLOWED_SCHEMES.has(scheme)) {
      // http:// is refused rather than upgraded: silently promoting it would
      // approve a domain the user was never shown, and honoring it would let
      // an approved origin be downgraded to a tamperable one.
      return { ok: false, reason: `scheme "${scheme}" is not allowed (https/wss only)` }
    }
  }

  if (rest.length === 0) return { ok: false, reason: 'missing host' }

  // Any path, query or fragment means this is not a bare origin. CSP would
  // accept a path, but path-scoped sources invite normalization mismatches;
  // we grant origins only.
  if (/[/?#]/.test(rest)) return { ok: false, reason: 'path, query or fragment is not allowed' }
  if (rest.includes('@')) return { ok: false, reason: 'credentials are not allowed' }

  let host = rest
  let port: string | undefined

  const portMatch = /:(\d{1,5})$/.exec(rest)
  if (portMatch) {
    host = rest.slice(0, portMatch.index)
    port = portMatch[1]!
    const portNum = Number(port)
    if (portNum < 1 || portNum > 65535) return { ok: false, reason: 'port out of range' }
    port = String(portNum) // canonical: drops leading zeroes
  }

  if (host.includes(':')) return { ok: false, reason: 'malformed host or port' }
  if (host.length === 0) return { ok: false, reason: 'missing host' }

  let wildcard = false
  if (host.startsWith('*.')) {
    wildcard = true
    host = host.slice(2)
  }
  if (host.includes('*')) return { ok: false, reason: 'wildcard is only allowed as a leading "*."' }

  if (isIpLiteral(host)) {
    // IP literals sidestep the naming that makes a grant reviewable, and are
    // the natural way to point a widget at a private-range address.
    return { ok: false, reason: 'IP literals are not allowed; declare a hostname' }
  }

  const labels = host.split('.')
  if (labels.length < 2) {
    // Also catches `localhost`. A widget granted localhost can reach whatever
    // else is listening on this machine, which is not a grant the consent
    // sheet could meaningfully describe.
    return { ok: false, reason: 'must be a dotted hostname (single-label hosts are not allowed)' }
  }
  for (const label of labels) {
    if (label.length === 0 || label.length > 63 || !LABEL.test(label)) {
      return { ok: false, reason: `invalid hostname label "${label}"` }
    }
  }

  // Rebuild from validated components. Nothing from `raw` survives into the
  // output except characters that passed every check above.
  const canonicalHost = `${wildcard ? '*.' : ''}${host.toLowerCase()}`
  return { ok: true, value: `${scheme}://${canonicalHost}${port ? `:${port}` : ''}` }
}

export interface ValidatedSources {
  accepted: string[]
  rejected: CspSourceRejection[]
}

/**
 * Validate a declared domain list.
 *
 * Rejections are returned rather than thrown: the consent sheet shows the user
 * exactly what the server asked for and what we refused, which is more
 * informative than a mount that fails with no explanation.
 */
export function validateSources(raw: unknown): ValidatedSources {
  const accepted: string[] = []
  const rejected: CspSourceRejection[] = []

  if (raw === undefined || raw === null) return { accepted, rejected }
  if (!Array.isArray(raw)) {
    return { accepted, rejected: [{ raw: String(raw), reason: 'not an array' }] }
  }

  const seen = new Set<string>()
  for (const entry of raw) {
    if (accepted.length >= MAX_SOURCES_PER_DIRECTIVE) {
      rejected.push({ raw: String(entry), reason: 'too many sources for one directive' })
      continue
    }
    const parsed = parseCspSource(entry)
    if (!parsed.ok) {
      rejected.push({ raw: typeof entry === 'string' ? entry : String(entry), reason: parsed.reason })
      continue
    }
    if (seen.has(parsed.value)) continue
    seen.add(parsed.value)
    accepted.push(parsed.value)
  }

  return { accepted, rejected }
}
