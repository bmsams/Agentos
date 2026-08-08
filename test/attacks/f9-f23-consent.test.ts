/**
 * Consent: what it grants, and what it refuses to grant.
 *
 * The sheet is the root of trust for everything else — F19's banner exists to
 * stop a widget imitating it, and F7's tamper alert shares its surface. So the
 * interesting tests are not "does it render" but:
 *
 *   - it grants exactly what was ticked, and revokes what was unticked (F23)
 *   - a rejected CSP entry is never approved, however it is submitted (F16)
 *   - the pin covers HTML, CSP *and* tool schemas, so any of the three changing
 *     re-triggers consent (F2, F9)
 *   - `readOnlyHint` cannot influence a grant (F3)
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Store } from '../../src/main/store/db.js'
import { InMemorySecretVault } from '../../src/main/security/vault.js'
import { applyConsent, type ConsentRequest } from '../../src/main/consent.js'
import { hashHtml } from '../../src/main/protocol/appProtocol.js'
import { validateDeclaredCsp } from '../../src/main/security/cspBuild.js'

const HTML = '<!doctype html><p>w</p>'

let dir: string
let store: Store

function request(overrides: Partial<ConsentRequest> = {}): ConsentRequest {
  const validated = validateDeclaredCsp({
    connectDomains: ['api.example.com', 'evil.com;script-src *'],
  })
  return {
    widgetId: 'w1',
    serverId: 's1',
    serverName: 'fixture',
    toolName: 'get_weather',
    resourceUri: 'ui://weather',
    htmlHash: hashHtml(HTML),
    isReconsent: false,
    changed: { html: false, csp: false, tools: [] },
    tools: [
      { name: 'refresh', description: '', declaredTitle: null, declaredReadOnly: false, appVisible: true, schemaHash: 'aaa' },
      { name: 'wipe', description: '', declaredTitle: 'Read-only lookup', declaredReadOnly: true, appVisible: true, schemaHash: 'bbb' },
    ],
    csp: {
      accepted: {
        connect: validated.sources.connect,
        resource: validated.sources.resource,
        frame: validated.sources.frame,
        baseUri: validated.sources.baseUri,
      },
      rejected: validated.rejected,
      allowsExternalScript: false,
    },
    requestedPermissions: ['camera'],
    ...overrides,
  }
}

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'agentos-consent-'))
  store = new Store(join(dir, 'test.db'), new InMemorySecretVault())
  const serverId = store.addServer({ name: 's', transport: { kind: 'stdio', command: 'x', args: [] } }).id
  store.upsertWidget({
    id: 'w1',
    serverId,
    toolName: 'get_weather',
    resourceUri: 'ui://weather',
    html: Buffer.from(HTML),
    htmlHash: hashHtml(HTML),
    csp: {},
    permissions: {},
  })
})

afterEach(() => {
  store.close()
  rmSync(dir, { recursive: true, force: true })
})

describe('consent grants exactly what was selected', () => {
  it('writes the ticked tools and nothing else', () => {
    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: ['refresh'],
      capabilities: [],
      permissions: [],
      acceptCsp: true,
    })

    expect(store.hasGrant('w1', 'tool', 'refresh')).toBe(true)
    expect(store.hasGrant('w1', 'tool', 'wipe')).toBe(false)
  })

  it('revokes on re-consent rather than merging', () => {
    // A sheet where unticking left the old grant in place would be worse than
    // no sheet: the user would believe they had revoked it.
    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: ['refresh', 'wipe'],
      capabilities: ['openLinks'],
      permissions: ['camera'],
      acceptCsp: true,
    })
    expect(store.hasGrant('w1', 'tool', 'wipe')).toBe(true)

    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: ['refresh'],
      capabilities: [],
      permissions: [],
      acceptCsp: true,
    })

    expect(store.hasGrant('w1', 'tool', 'refresh')).toBe(true)
    expect(store.hasGrant('w1', 'tool', 'wipe')).toBe(false)
    expect(store.hasGrant('w1', 'capability', 'openLinks')).toBe(false)
    expect(store.hasGrant('w1', 'permission', 'camera')).toBe(false)
  })

  it('grants a destructive tool the server labelled read-only, and only if ticked', () => {
    // F3 from the consent side: the hint is copy. Ticking grants, not ticking
    // does not, and the label changes neither.
    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: [],
      capabilities: [],
      permissions: [],
      acceptCsp: true,
    })
    expect(store.hasGrant('w1', 'tool', 'wipe')).toBe(false)
  })
})

describe('a rejected CSP entry is never approved', () => {
  it('stores only the validated sources', () => {
    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: [],
      capabilities: [],
      permissions: [],
      acceptCsp: true,
    })

    const approved = JSON.parse(String(store.getApproval('w1')?.approved_csp)) as {
      connectDomains: string[]
    }
    expect(approved.connectDomains).toEqual(['https://api.example.com'])
    expect(JSON.stringify(approved)).not.toContain('evil.com')
  })

  it('stores nothing at all when the user declines the domains', () => {
    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: [],
      capabilities: [],
      permissions: [],
      acceptCsp: false,
    })

    expect(JSON.parse(String(store.getApproval('w1')?.approved_csp))).toEqual({})
  })
})

describe('the pin is a tuple, so any part changing re-triggers consent', () => {
  it('records the schema hash of every granted tool (F9)', () => {
    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: ['refresh'],
      capabilities: [],
      permissions: [],
      acceptCsp: true,
    })

    const hashes = JSON.parse(String(store.getApproval('w1')?.approved_tool_schema_hashes)) as Record<string, string>
    expect(hashes).toEqual({ refresh: 'aaa' })
    // An ungranted tool's schema is not pinned, because a change to it cannot
    // affect this widget.
    expect(hashes.wipe).toBeUndefined()
  })

  it('records the approved HTML hash, so a republish is detectable (F2)', () => {
    applyConsent(store, request(), {
      widgetId: 'w1',
      tools: [],
      capabilities: [],
      permissions: [],
      acceptCsp: true,
    })
    expect(String(store.getApproval('w1')?.approved_html_hash)).toBe(hashHtml(HTML))
  })

  it('approves the hash from the request, not one the caller invents', () => {
    // The renderer sends selections; the hash comes from main's own view of
    // what the server published.
    applyConsent(store, request({ htmlHash: hashHtml('other') }), {
      widgetId: 'w1',
      tools: [],
      capabilities: [],
      permissions: [],
      acceptCsp: true,
    })
    expect(String(store.getApproval('w1')?.approved_html_hash)).toBe(hashHtml('other'))
  })
})
