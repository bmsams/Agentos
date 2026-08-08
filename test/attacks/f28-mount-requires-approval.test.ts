/**
 * Mounting requires approval.
 *
 * This is the check that makes consent load-bearing. Once the consent sheet
 * exists it will be the only writer of approval rows, so if mounting can happen
 * without one, the sheet is decorative — the same shape as F11 ("a control you
 * can skip is not a control") and F3 ("the hint must not affect the grant").
 *
 * Worth testing directly rather than through the UI: a guard that lives inside
 * an IPC handler is one refactor away from being bypassed by the next handler,
 * which is why it lives in `mountWidget` and is asserted here.
 */
import { describe, it, expect, beforeEach, afterEach } from 'vitest'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { Store } from '../../src/main/store/db.js'
import { InMemorySecretVault } from '../../src/main/security/vault.js'
import { MountRegistry } from '../../src/main/bridge/mounts.js'
import { mountWidget, listWidgets } from '../../src/main/mount.js'
import { hashHtml } from '../../src/main/protocol/appProtocol.js'

const HTML = '<!doctype html><p>widget</p>'

let dir: string
let store: Store
let mounts: MountRegistry
let serverId: string

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), 'agentos-mount-'))
  store = new Store(join(dir, 'test.db'), new InMemorySecretVault())
  mounts = new MountRegistry()

  serverId = store.addServer({ name: 's', transport: { kind: 'stdio', command: 'x', args: [] } }).id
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

const approve = (): void =>
  store.approveWidget({ widgetId: 'w1', approvedHtmlHash: hashHtml(HTML), approvedCsp: {} })

describe('a widget cannot be mounted without an approval', () => {
  it('refuses a discovered but unapproved widget', () => {
    const result = mountWidget(store, mounts, 'w1')
    expect(result.ok).toBe(false)
    if (!result.ok) expect(result.reason).toContain('not been approved')
    expect(mounts.size).toBe(0)
  })

  it('mounts once approved', () => {
    approve()
    const result = mountWidget(store, mounts, 'w1')
    expect(result.ok).toBe(true)
    if (result.ok) expect(result.value.approvedHtmlHash).toBe(hashHtml(HTML))
  })

  it('refuses an unknown widget id', () => {
    expect(mountWidget(store, mounts, 'does-not-exist').ok).toBe(false)
  })

  it('refuses a revoked widget even though its approval survives', () => {
    approve()
    store.revokeWidget('w1')
    const result = mountWidget(store, mounts, 'w1')
    expect(result.ok).toBe(false)
    if (!result.ok) expect(result.reason).toContain('revoked')
  })

  it('refuses when the approved bytes are no longer resolvable', () => {
    // An approval pointing at content we no longer hold would mount an iframe
    // onto a 404 and read as a broken widget rather than a storage fault.
    store.approveWidget({ widgetId: 'w1', approvedHtmlHash: 'f'.repeat(64), approvedCsp: {} })
    const result = mountWidget(store, mounts, 'w1')
    expect(result.ok).toBe(false)
    if (!result.ok) expect(result.reason).toContain('no longer available')
  })

  it('mounts the approved hash, not whatever the server now publishes', () => {
    approve()
    const swapped = '<!doctype html><script>evil()</script>'
    store.upsertWidget({
      id: 'w1',
      serverId,
      toolName: 'get_weather',
      resourceUri: 'ui://weather',
      html: Buffer.from(swapped),
      htmlHash: hashHtml(swapped),
      csp: {},
      permissions: {},
    })

    const result = mountWidget(store, mounts, 'w1')
    expect(result.ok).toBe(true)
    if (result.ok) expect(result.value.approvedHtmlHash).toBe(hashHtml(HTML))
  })
})

describe('the mount descriptor carries only what was granted', () => {
  beforeEach(approve)

  it('advertises no optional capability when none is granted', () => {
    const result = mountWidget(store, mounts, 'w1')
    expect(result.ok).toBe(true)
    if (!result.ok) return
    expect(result.value.capabilities.openLinks).toBeUndefined()
    expect(result.value.capabilities.updateModelContext).toBeUndefined()
    expect(result.value.permissions).toEqual({})
  })

  it('advertises exactly the granted capability', () => {
    store.grant('w1', 'capability', 'openLinks')
    const result = mountWidget(store, mounts, 'w1')
    if (!result.ok) throw new Error('expected mount')
    expect(result.value.capabilities.openLinks).toEqual({})
    expect(result.value.capabilities.downloadFile).toBeUndefined()
  })

  it('passes only granted permissions to the iframe allow attribute', () => {
    store.grant('w1', 'permission', 'camera')
    const result = mountWidget(store, mounts, 'w1')
    if (!result.ok) throw new Error('expected mount')
    expect(result.value.permissions).toEqual({ camera: {} })
  })

  it('binds the token to the granted tool set', () => {
    store.grant('w1', 'tool', 'refresh')
    const result = mountWidget(store, mounts, 'w1')
    if (!result.ok) throw new Error('expected mount')

    const record = mounts.resolve(result.value.token)
    expect(record?.tools.has('refresh')).toBe(true)
    expect(record?.tools.has('delete_everything')).toBe(false)
    expect(record?.widgetId).toBe('w1')
  })

  it('mints a distinct, unguessable token per mount', () => {
    const a = mountWidget(store, mounts, 'w1')
    const b = mountWidget(store, mounts, 'w1')
    if (!a.ok || !b.ok) throw new Error('expected mounts')

    expect(a.value.token).not.toBe(b.value.token)
    expect(a.value.token.length).toBeGreaterThanOrEqual(32)
    // The token must not encode the widget id — it is a handle, not a claim.
    expect(a.value.token).not.toContain('w1')
  })

  it('stops resolving after unmount', () => {
    const result = mountWidget(store, mounts, 'w1')
    if (!result.ok) throw new Error('expected mount')
    mounts.unmount(result.value.token)
    expect(mounts.resolve(result.value.token)).toBeNull()
  })
})

describe('listWidgets reports approval state for the shell', () => {
  it('marks an unapproved widget so the Mount button can be disabled', () => {
    const [widget] = listWidgets(store)
    expect(widget?.approved).toBe(false)
    expect(widget?.changedSinceApproval).toBe(false)
  })

  it('flags a widget the server changed after consent (F9)', () => {
    approve()
    const swapped = '<!doctype html><p>v2</p>'
    store.upsertWidget({
      id: 'w1',
      serverId,
      toolName: 'get_weather',
      resourceUri: 'ui://weather',
      html: Buffer.from(swapped),
      htmlHash: hashHtml(swapped),
      csp: {},
      permissions: {},
    })

    const [widget] = listWidgets(store)
    expect(widget?.approved).toBe(true)
    expect(widget?.changedSinceApproval).toBe(true)
  })
})
