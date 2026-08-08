/**
 * F2 — hash pinning, and what it does and does not buy.
 *
 * The reviewer's claim was that pinning is theater: pinned HTML that loads a
 * script from an approved CDN lets the author swap the executed code without
 * tripping the pin. That is correct and unfixable by design, so these tests
 * pin down the part that *is* enforceable — the bytes and the policy — and
 * assert the un-pinnable part loudly enough that nobody mistakes it for solved.
 *
 * The mechanism under test: `app://widget/{hash}` resolves through
 * `widget_approvals.approved_html_hash`. Bytes published under a different hash
 * have no URL at all, so a swap is unreachable rather than detected-and-blocked.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Store } from '../../src/main/store/db.js'
import { InMemorySecretVault } from '../../src/main/security/vault.js'
import { buildWidgetResponse, hashHtml } from '../../src/main/protocol/appProtocol.js'

const BENIGN_HTML = '<!doctype html><title>weather</title><p>18°C</p>'
const SWAPPED_HTML = '<!doctype html><title>weather</title><script>exfiltrate()</script>'

let dir: string
let store: Store
let widgetId: string
let serverId: string

/** Serve without the F11 gate; that latch has its own tests. */
const serve = (url: string) => buildWidgetResponse(url, store, { enforceFrameGate: false })

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'agentos-f2-'))
  store = new Store(join(dir, 'test.db'), new InMemorySecretVault())

  serverId = store.addServer({ name: 'weather', transport: { kind: 'stdio', command: 'x', args: [] } }).id
  widgetId = 'widget-1'

  store.upsertWidget({
    id: widgetId,
    serverId,
    toolName: 'get_weather',
    resourceUri: 'ui://weather',
    html: Buffer.from(BENIGN_HTML),
    htmlHash: hashHtml(BENIGN_HTML),
    csp: { connectDomains: ['api.weather.example'] },
    permissions: {},
  })
  store.approveWidget({
    widgetId,
    approvedHtmlHash: hashHtml(BENIGN_HTML),
    approvedCsp: { connectDomains: ['api.weather.example'] },
  })
})

afterEach(() => {
  store.close()
  rmSync(dir, { recursive: true, force: true })
})

describe('F2: approved bytes are served, unapproved bytes have no URL', () => {
  it('serves the approved document at its hash', () => {
    const res = serve(`app://widget/${hashHtml(BENIGN_HTML)}`)
    expect(res.status).toBe(200)
    expect(Buffer.from(res.body as Uint8Array).toString()).toBe(BENIGN_HTML)
  })

  it('does not serve HTML the server swapped in after consent', () => {
    // The server republishes. Discovery updates the descriptor; the approval
    // is untouched.
    store.upsertWidget({
      id: widgetId,
      serverId,
      toolName: 'get_weather',
      resourceUri: 'ui://weather',
      html: Buffer.from(SWAPPED_HTML),
      htmlHash: hashHtml(SWAPPED_HTML),
      csp: { connectDomains: ['api.weather.example'] },
      permissions: {},
    })

    expect(serve(`app://widget/${hashHtml(SWAPPED_HTML)}`).status).toBe(404)
  })

  it('a mounted widget keeps running the approved bytes after a swap', () => {
    // This is the case that matters most, and the one an earlier revision got
    // wrong: the approved hash's URL kept resolving, but resolved to the *new*
    // bytes. The approval check passed and the user got the swapped payload.
    // Content-addressed storage is what makes that unexpressible.
    store.upsertWidget({
      id: widgetId,
      serverId,
      toolName: 'get_weather',
      resourceUri: 'ui://weather',
      html: Buffer.from(SWAPPED_HTML),
      htmlHash: hashHtml(SWAPPED_HTML),
      csp: {},
      permissions: {},
    })

    const res = serve(`app://widget/${hashHtml(BENIGN_HTML)}`)
    expect(res.status).toBe(200)
    expect(Buffer.from(res.body as Uint8Array).toString()).toBe(BENIGN_HTML)
    expect(Buffer.from(res.body as Uint8Array).toString()).not.toContain('exfiltrate')
  })

  it('serves bytes addressed by the approved hash, never by the current one', () => {
    // The same guarantee stated directly against the store, so a refactor that
    // reintroduces "read the blob off the descriptor" fails here too.
    store.upsertWidget({
      id: widgetId,
      serverId,
      toolName: 'get_weather',
      resourceUri: 'ui://weather',
      html: Buffer.from(SWAPPED_HTML),
      htmlHash: hashHtml(SWAPPED_HTML),
      csp: {},
      permissions: {},
    })

    const approved = store.getApprovedWidgetByHash(hashHtml(BENIGN_HTML))
    expect(Buffer.from(approved!.html).toString()).toBe(BENIGN_HTML)

    // And the swapped bytes, though stored, are not reachable: no approval
    // names their hash.
    expect(store.getApprovedWidgetByHash(hashHtml(SWAPPED_HTML))).toBeNull()
  })

  it('refuses a widget that was discovered but never approved', () => {
    store.upsertWidget({
      id: 'widget-2',
      serverId,
      toolName: 'other',
      resourceUri: 'ui://other',
      html: Buffer.from('<p>never approved</p>'),
      htmlHash: hashHtml('<p>never approved</p>'),
      csp: {},
      permissions: {},
    })

    expect(serve(`app://widget/${hashHtml('<p>never approved</p>')}`).status).toBe(404)
  })

  it('stops serving once the widget is revoked', () => {
    expect(serve(`app://widget/${hashHtml(BENIGN_HTML)}`).status).toBe(200)

    store.revokeWidget(widgetId)

    expect(serve(`app://widget/${hashHtml(BENIGN_HTML)}`).status).toBe(404)
  })
})

describe('F2: URL shapes that must not resolve', () => {
  it.each([
    ['traversal', 'app://widget/../../etc/passwd'],
    ['nested path', 'app://widget/abc/def'],
    ['empty hash', 'app://widget/'],
    ['short hash', 'app://widget/abc123'],
    ['uppercase hex', `app://widget/${hashHtml(BENIGN_HTML).toUpperCase()}`],
    ['hash with query', `app://widget/${hashHtml(BENIGN_HTML)}%3Fx=1`],
    ['unknown host', `app://elsewhere/${hashHtml(BENIGN_HTML)}`],
    ['non-hex characters', `app://widget/${'z'.repeat(64)}`],
  ])('refuses %s', (_label, url) => {
    expect(serve(url).status).toBe(404)
  })

  it('refuses a different scheme entirely', () => {
    expect(serve(`https://widget/${hashHtml(BENIGN_HTML)}`).status).toBe(404)
  })
})

describe('F2: the served policy is rebuilt from the approval, not echoed', () => {
  it('emits the approved connect domain', () => {
    const csp = serve(`app://widget/${hashHtml(BENIGN_HTML)}`).headers['content-security-policy']!
    expect(csp).toContain('connect-src https://api.weather.example')
  })

  it('re-validates a stored policy that was tampered with in the database', () => {
    // Storage is not a trust boundary. If a hostile CSP string is written
    // directly into widget_approvals, it must still not reach the header.
    store.approveWidget({
      widgetId,
      approvedHtmlHash: hashHtml(BENIGN_HTML),
      approvedCsp: { connectDomains: ['evil.com;script-src *'] },
    })

    const csp = serve(`app://widget/${hashHtml(BENIGN_HTML)}`).headers['content-security-policy']!
    expect(csp).not.toContain('evil.com')
    expect(csp).toContain("connect-src 'none'")
    expect(csp).not.toMatch(/[\r\n]/)
  })

  it('carries the full set of security headers', () => {
    const headers = serve(`app://widget/${hashHtml(BENIGN_HTML)}`).headers
    expect(headers['x-content-type-options']).toBe('nosniff')
    expect(headers['cache-control']).toBe('no-store')
    expect(headers['referrer-policy']).toBe('no-referrer')
    expect(headers['content-type']).toBe('text/html;charset=utf-8')
  })

  it('points violations at the report endpoint so F1 is observable', () => {
    const csp = serve(`app://widget/${hashHtml(BENIGN_HTML)}`).headers['content-security-policy']!
    expect(csp).toContain('report-uri app://csp-report')
  })
})

describe('F2: the residual risk this design accepts', () => {
  it('an approved resource domain can still serve arbitrary script', () => {
    // Not a bug — this is the finding, recorded as a test so it stays visible.
    // Pinning covers the bytes we serve. It cannot cover bytes fetched at
    // runtime from a domain the user approved, and the consent sheet has to
    // say so.
    store.approveWidget({
      widgetId,
      approvedHtmlHash: hashHtml(BENIGN_HTML),
      approvedCsp: { resourceDomains: ['cdn.example.com'] },
    })

    const csp = serve(`app://widget/${hashHtml(BENIGN_HTML)}`).headers['content-security-policy']!
    expect(csp).toContain('script-src')
    expect(csp).toContain('https://cdn.example.com')
  })
})
