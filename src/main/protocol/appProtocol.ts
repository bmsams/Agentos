/**
 * The `app://` protocol handler (F1, F2, F16).
 *
 * This is the module F1's whole fix rests on. A `<meta http-equiv>` CSP cannot
 * express several of the directives we need and only applies once parsing has
 * begun, so widget documents are served from a custom scheme with **real
 * response headers** instead.
 *
 * Two properties are load-bearing:
 *
 *   - **The URL is the approval.** `app://widget/{hash}` resolves through
 *     `widget_approvals.approved_html_hash`. Bytes the server has since
 *     published under a different hash have no URL, so a post-consent swap is
 *     not "detected and blocked" — it is simply unreachable (F2).
 *
 *   - **The header is rebuilt, never echoed.** The stored approved CSP is
 *     re-validated on every request rather than trusted because it was
 *     validated once on the way in. Storage is not a trust boundary; a row can
 *     be edited (F7 makes the same point about `servers`), and F16 is what
 *     happens if a hostile string reaches the header.
 *
 * `buildWidgetResponse` is pure so the routing and header rules are testable
 * without an Electron runtime.
 */
import { createHash } from 'node:crypto'
import { buildCspHeader, validateDeclaredCsp } from '../security/cspBuild.js'
import { assertWidgetFramesAllowed } from '../security/preflight.js'
import type { Store } from '../store/db.js'

export const APP_SCHEME = 'app'
export const CSP_REPORT_URI = 'app://csp-report'

/** sha256, hex. The addressing scheme for pinned widget bytes. */
export function hashHtml(html: string | Uint8Array): string {
  return createHash('sha256').update(html).digest('hex')
}

/** Exactly 64 lowercase hex characters — anything else is not one of ours. */
const HASH_PATTERN = /^[a-f0-9]{64}$/

export interface HandlerResponse {
  status: number
  headers: Record<string, string>
  body: Uint8Array | string
}

function notFound(reason: string): HandlerResponse {
  return {
    status: 404,
    // The reason goes in a header of our own choosing, never reflected from
    // the request — reflecting request content into a response is the other
    // half of the header-injection family F16 belongs to.
    headers: { 'content-type': 'text/plain;charset=utf-8', 'x-agentos-reason': reason },
    body: 'Not found',
  }
}

/**
 * Headers applied to every widget document.
 *
 * `nosniff` matters more than usual here: widget HTML is attacker-authored, and
 * MIME sniffing would let a document that declares itself HTML be treated as
 * something else entirely.
 */
function securityHeaders(csp: string): Record<string, string> {
  return {
    'content-type': 'text/html;charset=utf-8',
    'content-security-policy': csp,
    'x-content-type-options': 'nosniff',
    'cross-origin-resource-policy': 'same-origin',
    'cross-origin-embedder-policy': 'require-corp',
    'referrer-policy': 'no-referrer',
    // Pinned bytes are immutable, but caching a *denied* response would be a
    // way to keep serving something after its approval was revoked.
    'cache-control': 'no-store',
  }
}

/**
 * Resolve one `app://` request.
 *
 * @param url    the request URL
 * @param store  approval lookup
 * @param opts.enforceFrameGate when true (the default in production), refuses
 *        to serve widget bytes unless the F11 hardening latch has passed.
 */
export function buildWidgetResponse(
  url: string,
  store: Pick<Store, 'getApprovedWidgetByHash'>,
  opts: { enforceFrameGate?: boolean } = {},
): HandlerResponse {
  let parsed: URL
  try {
    parsed = new URL(url)
  } catch {
    return notFound('unparseable-url')
  }

  if (parsed.protocol !== `${APP_SCHEME}:`) return notFound('wrong-scheme')

  if (parsed.host !== 'widget') return notFound('unknown-host')

  // `URL` has already normalized `.` and `..` segments, so this is a shape
  // check rather than a traversal defence — but the strict hash pattern below
  // is what actually makes traversal meaningless, since nothing but 64 hex
  // characters can ever reach the lookup.
  const segments = parsed.pathname.split('/').filter(Boolean)
  if (segments.length !== 1) return notFound('bad-path')

  const hash = segments[0]!
  if (!HASH_PATTERN.test(hash)) return notFound('bad-hash')

  if (opts.enforceFrameGate !== false) {
    try {
      assertWidgetFramesAllowed()
    } catch {
      // The renderer is not verifiably hardened, so there is nowhere safe to
      // put this document (F11).
      return notFound('frames-not-permitted')
    }
  }

  const approved = store.getApprovedWidgetByHash(hash)
  if (!approved) return notFound('not-approved')

  // Re-validate rather than trusting what is in the row. Storage is not a
  // trust boundary, and this is the last point before a string becomes a
  // header (F16).
  let declared: unknown
  try {
    declared = JSON.parse(approved.approvedCsp)
  } catch {
    declared = {}
  }
  const { sources } = validateDeclaredCsp((declared ?? {}) as Record<string, never>)

  return {
    status: 200,
    headers: securityHeaders(buildCspHeader(sources, { reportUri: CSP_REPORT_URI })),
    body: approved.html,
  }
}

/**
 * Install the handler on Electron's protocol module.
 *
 * Kept separate from `buildWidgetResponse` so the rules above can be tested
 * without booting Electron, and so this adapter stays small enough to read.
 */
export function registerAppProtocol(
  protocol: { handle: (scheme: string, handler: (request: Request) => Promise<Response> | Response) => void },
  store: Store,
  onCspViolation?: (report: unknown) => void,
): void {
  protocol.handle(APP_SCHEME, async (request: Request): Promise<Response> => {
    const url = new URL(request.url)

    // CSP violation reports. This is what turns F1's regression check from
    // "the fetch should fail" into something observable: the widget cannot
    // report on its own behalf, but the browser reports on it.
    if (url.host === 'csp-report') {
      if (request.method !== 'POST') return new Response('Method not allowed', { status: 405 })
      try {
        onCspViolation?.(await request.json())
      } catch {
        onCspViolation?.({ malformed: true })
      }
      return new Response(null, { status: 204 })
    }

    const result = buildWidgetResponse(request.url, store)
    // Copy into a fresh Uint8Array: node:sqlite hands back a view whose
    // underlying buffer type does not satisfy BodyInit, and a copy is cheaper
    // than reasoning about the view's lifetime.
    const body =
      typeof result.body === 'string' ? result.body : new Uint8Array(result.body).slice().buffer
    return new Response(body, { status: result.status, headers: result.headers })
  })
}
