/**
 * Typed view of the preload surface.
 *
 * Everything here is a *request*. Main re-derives authority on each call — it
 * resolves the mount token itself and re-reads grants from the store — so a
 * compromised renderer can ask for things it will not receive. Nothing in this
 * file should be read as a permission.
 */

export interface ServerSummary {
  id: string
  name: string
  transport: { kind: 'stdio' | 'http' }
  versionPin: string | null
  enabled: boolean
  integrity: 'ok' | 'tampered'
}

export interface WidgetSummary {
  id: string
  serverId: string
  toolName: string
  resourceUri: string
  htmlHash: string
  approved: boolean
  changedSinceApproval: boolean
  grantedTools: string[]
}

export interface MountDescriptor {
  token: string
  widgetId: string
  approvedHtmlHash: string
  capabilities: Record<string, unknown>
  permissions: Record<string, Record<string, never>>
  title: string
  /** Cached result replayed at handshake so the widget renders on mount (F5). */
  coldMount?: { toolName: string; arguments: Record<string, unknown>; result: unknown; ts: number }
}

export type MountResult =
  | { ok: true; value: MountDescriptor }
  | { ok: false; reason: string }

export interface DiscoveryReport {
  serverId: string
  widgets: Array<{ id: string; toolName: string; unapproved: boolean; changedSinceApproval: boolean }>
  skipped: Array<{ toolName: string; reason: string }>
}

interface HostBridge {
  onHostEvent(handler: (event: unknown) => void): () => void
  bridgeRequest(token: string, frame: { method: string; params?: unknown }): Promise<unknown>
  servers: {
    list(): Promise<{ servers: ServerSummary[]; vaultUnavailableReason: string | null }>
    add(spec: unknown): Promise<{ ok: boolean; reason?: string }>
    discover(serverId: string): Promise<{ ok: boolean; report?: DiscoveryReport; reason?: string }>
  }
  widgets: {
    list(): Promise<{ widgets: WidgetSummary[] }>
    mount(widgetId: string): Promise<MountResult>
    unmount(token: string): Promise<unknown>
  }
}

export function host(): HostBridge {
  const api = (globalThis as { host?: HostBridge }).host
  if (!api) throw new Error('preload bridge is unavailable')
  return api
}
