/**
 * Mount tokens — how main keeps authority while the bridge runs in the renderer.
 *
 * The SDK's `PostMessageTransport` needs `iframe.contentWindow`, so the
 * `AppBridge` has to live in the renderer. LLD v1 assumed the router would sit
 * in main with the renderer out of the data path; that is not achievable, so the
 * rule was restated rather than dropped: **the renderer carries data but never
 * decides.**
 *
 * A mount token is the mechanism. Main mints one per mounted widget and keeps
 * the mapping. The renderer receives an opaque string, cannot construct one, and
 * cannot read what it authorizes — it only hands it back on every request, and
 * main re-derives (widgetId, serverId, grants) from its own table. A widget id
 * asserted by the renderer is never believed.
 *
 * ## The residual, stated plainly
 *
 * A compromised renderer can present a token it legitimately holds for one of
 * its own mounted widgets while claiming to be a different one. Main still
 * enforces *that token's* grants correctly, so the compromised renderer gains
 * nothing it did not already have — but it can confuse which of its own mounts
 * is speaking. A renderer that compromised is already fatal to UI integrity, and
 * no token scheme fixes that from inside the same process.
 */
import { randomBytes } from 'node:crypto'
import type { CapabilityGrant, PermissionGrant } from '../../shared/types.js'

export interface MountRecord {
  widgetId: string
  serverId: string
  /** Tools the user granted this widget. */
  tools: ReadonlySet<string>
  capabilities: ReadonlySet<CapabilityGrant>
  permissions: ReadonlySet<PermissionGrant>
  mountedAt: number
}

/** 256 bits of randomness; not guessable and not derived from the widget id. */
function mintToken(): string {
  return randomBytes(32).toString('base64url')
}

export class MountRegistry {
  readonly #mounts = new Map<string, MountRecord>()

  mount(record: Omit<MountRecord, 'mountedAt'>): string {
    const token = mintToken()
    this.#mounts.set(token, { ...record, mountedAt: Date.now() })
    return token
  }

  /**
   * Resolve a token.
   *
   * Returns `null` for anything unrecognized, including a token for a widget
   * that has since been unmounted — an unmounted widget's traffic is refused
   * rather than served from a stale grant set.
   */
  resolve(token: unknown): MountRecord | null {
    if (typeof token !== 'string') return null
    return this.#mounts.get(token) ?? null
  }

  unmount(token: string): void {
    this.#mounts.delete(token)
  }

  /** Drop every mount for a widget, e.g. on revocation or re-consent. */
  unmountWidget(widgetId: string): void {
    for (const [token, record] of this.#mounts) {
      if (record.widgetId === widgetId) this.#mounts.delete(token)
    }
  }

  /** Drop every mount belonging to a server, e.g. on disconnect or quarantine. */
  unmountServer(serverId: string): void {
    for (const [token, record] of this.#mounts) {
      if (record.serverId === serverId) this.#mounts.delete(token)
    }
  }

  get size(): number {
    return this.#mounts.size
  }
}
