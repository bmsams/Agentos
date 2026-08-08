/**
 * CSP header synthesis (F1, F2, F17).
 *
 * Two things this module is careful about:
 *
 * **F17** — `form-action` and `base-uri` do *not* fall back to `default-src`.
 * The MCP Apps spec's own restrictive default omits both, which means a widget
 * running under `default-src 'none'; connect-src 'none'` can still exfiltrate
 * by auto-submitting a form to an arbitrary origin. Our template is therefore
 * a superset of the spec's, never a copy of it.
 *
 * **F2** — the header is always built from the *approved* source set, never
 * from whatever the server currently declares. The type system carries that:
 * this module accepts `ApprovedCspSources`, which can only be produced by
 * validation, so a raw server object cannot be passed in by accident.
 */
import { validateSources, type CspSourceRejection } from './cspDomain.js'

/**
 * Canonical, already-validated sources.
 *
 * The brand makes it a type error to hand this function a freshly-declared
 * server object — the only way to get one is through `validateDeclaredCsp`.
 */
export interface ApprovedCspSources {
  readonly __canonical: true
  connect: string[]
  resource: string[]
  frame: string[]
  baseUri: string[]
}

export interface DeclaredCsp {
  connectDomains?: unknown
  resourceDomains?: unknown
  frameDomains?: unknown
  baseUriDomains?: unknown
}

export interface CspValidation {
  sources: ApprovedCspSources
  rejected: Record<'connect' | 'resource' | 'frame' | 'baseUri', CspSourceRejection[]>
  /** True when the server asked for anything we refused — surfaced in consent. */
  hasRejections: boolean
}

export function validateDeclaredCsp(declared: DeclaredCsp | undefined): CspValidation {
  const connect = validateSources(declared?.connectDomains)
  const resource = validateSources(declared?.resourceDomains)
  const frame = validateSources(declared?.frameDomains)
  const baseUri = validateSources(declared?.baseUriDomains)

  const rejected = {
    connect: connect.rejected,
    resource: resource.rejected,
    frame: frame.rejected,
    baseUri: baseUri.rejected,
  }

  return {
    sources: {
      __canonical: true,
      connect: connect.accepted,
      resource: resource.accepted,
      frame: frame.accepted,
      baseUri: baseUri.accepted,
    },
    rejected,
    hasRejections: Object.values(rejected).some((list) => list.length > 0),
  }
}

/** An empty approved set — used for zero-grant preview mounts (P4). */
export function emptyApprovedSources(): ApprovedCspSources {
  return { __canonical: true, connect: [], resource: [], frame: [], baseUri: [] }
}

/**
 * Final defensive check before a token reaches the header.
 *
 * `cspDomain.parseCspSource` already guarantees this shape. Re-asserting here
 * means F16 has two independent gates rather than one, so a future refactor
 * that loosens the parser cannot silently open the header.
 */
const CANONICAL_SOURCE = /^(https|wss):\/\/(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+(:\d{1,5})?$/

function canonicalOnly(sources: string[]): string[] {
  return sources.filter((s) => CANONICAL_SOURCE.test(s))
}

/** `directive <sources>`, falling back to `'none'` when nothing is approved. */
function emit(directive: string, sources: string[], fallback = "'none'"): string {
  const safe = canonicalOnly(sources)
  return `${directive} ${safe.length > 0 ? safe.join(' ') : fallback}`
}

/** `directive <keywords> [approved resource domains]`. */
function emitWithKeywords(directive: string, keywords: string[], sources: string[]): string {
  return `${directive} ${[...keywords, ...canonicalOnly(sources)].join(' ')}`
}

export interface CspOptions {
  /**
   * Where CSP violation reports are POSTed. The `app://` handler records them,
   * which is what turns F1's "must fail with a violation" into an assertion
   * the attack suite can actually make.
   */
  reportUri?: string
}

/**
 * Build the `Content-Security-Policy` header value for a widget document.
 *
 * On `'self'`: it is kept for spec conformance but is inert here. A widget
 * iframe carries `sandbox="allow-scripts"` without `allow-same-origin`, so its
 * origin is opaque and `'self'` matches nothing (F24). Inline script runs on
 * `'unsafe-inline'` alone. This is why widget HTML must be self-contained, and
 * why nonce/hash hardening is not available to us without granting
 * `allow-same-origin` — which we never do.
 *
 * On `frame-ancestors`: deliberately omitted. The widget document *must* be
 * framable, since framing it is the entire point. Widget-in-widget nesting is
 * prevented by `frame-src` instead, which never contains the `app:` scheme.
 */
export function buildCspHeader(sources: ApprovedCspSources, options: CspOptions = {}): string {
  const { connect, resource, frame, baseUri } = sources

  const directives = [
    "default-src 'none'",

    // Script and style: 'unsafe-inline' is load-bearing (see F24 above).
    emitWithKeywords('script-src', ["'self'", "'unsafe-inline'"], resource),
    emitWithKeywords('style-src', ["'self'", "'unsafe-inline'"], resource),

    emitWithKeywords('img-src', ["'self'", 'data:'], resource),
    emitWithKeywords('font-src', ["'self'", 'data:'], resource),
    emitWithKeywords('media-src', ["'self'", 'data:'], resource),

    emit('connect-src', connect),
    emit('frame-src', frame),

    // --- F17: neither of these falls back to default-src ---
    emit('base-uri', baseUri),
    "form-action 'none'",

    // Not covered by default-src in every engine; stated explicitly.
    "object-src 'none'",
    "worker-src 'none'",

    // Defense in depth: if the iframe `sandbox` attribute were ever wrong, the
    // header still forces an opaque origin. Omitting `allow-forms` blocks form
    // submission outright, independently of `form-action` above.
    'sandbox allow-scripts',
  ]

  if (options.reportUri) directives.push(`report-uri ${options.reportUri}`)

  return directives.join('; ')
}
