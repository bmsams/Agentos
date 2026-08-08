/**
 * Mounting a widget.
 *
 * The rule this module exists to enforce: **a widget with no approval row
 * cannot be mounted.** Once the consent sheet lands it is the only thing that
 * writes approvals, so this check is what makes consent load-bearing rather
 * than advisory. It lives in a named function with its own tests instead of
 * inside an IPC handler, because a guard buried in a handler is a guard that
 * gets skipped by the next handler someone adds.
 *
 * What the renderer receives is deliberately thin: an opaque token, the hash to
 * put in the iframe `src`, and the capability/permission sets to hand the
 * bridge. It never receives grants it could reason about or a widget id it
 * could substitute — main re-derives all of that from the token on every call.
 */
import { buildHostCapabilities } from './bridge/policy.js'
import type { CapabilityGrant, PermissionGrant } from '../shared/types.js'
import type { Store } from './store/db.js'
import type { MountRegistry } from './bridge/mounts.js'
import type { ResultCache } from './resultCache.js'

const CAPABILITY_GRANTS: readonly CapabilityGrant[] = [
  'openLinks',
  'downloadFile',
  'message',
  'updateModelContext',
  'displayMode',
  'logging',
]

const PERMISSION_GRANTS: readonly PermissionGrant[] = [
  'camera',
  'microphone',
  'geolocation',
  'clipboardWrite',
]

export interface MountDescriptor {
  token: string
  widgetId: string
  /** Goes straight into `app://widget/{hash}`. Always the *approved* hash. */
  approvedHtmlHash: string
  /** `McpUiHostCapabilities` for this widget, derived from its grants. */
  capabilities: Record<string, unknown>
  /** Only what was granted; shapes the iframe `allow` attribute (F23). */
  permissions: Record<string, Record<string, never>>
  title: string
  /**
   * Cached result replayed at handshake so the widget renders on mount (F5).
   * Absent until the widget has been invoked at least once.
   */
  coldMount?: { toolName: string; arguments: Record<string, unknown>; result: unknown; ts: number }
}

export type MountResult =
  | { ok: true; value: MountDescriptor }
  | { ok: false; reason: string }

export function mountWidget(
  store: Store,
  mounts: MountRegistry,
  widgetId: string,
  cache?: ResultCache,
): MountResult {
  const widget = store.getWidget(widgetId)
  if (!widget) return { ok: false, reason: 'no such widget' }
  if (Number(widget.revoked) === 1) return { ok: false, reason: 'widget has been revoked' }

  const approval = store.getApproval(widgetId)
  if (!approval) {
    // The load-bearing check. Until the consent sheet writes an approval, a
    // widget cannot be mounted by any path.
    return { ok: false, reason: 'widget has not been approved' }
  }

  const approvedHtmlHash = String(approval.approved_html_hash)

  // Approved bytes must still be resolvable. An approval pointing at content we
  // no longer hold would mount an iframe onto a 404, which reads as a broken
  // widget rather than as the storage problem it is.
  if (!store.getApprovedWidgetByHash(approvedHtmlHash)) {
    return { ok: false, reason: 'approved content is no longer available' }
  }

  const grantedTools = new Set(store.listGrants(widgetId, 'tool'))

  const grantedCapabilities = new Set(
    CAPABILITY_GRANTS.filter((c) => store.hasGrant(widgetId, 'capability', c)),
  )
  const grantedPermissions = new Set(
    PERMISSION_GRANTS.filter((p) => store.hasGrant(widgetId, 'permission', p)),
  )

  const token = mounts.mount({
    widgetId,
    serverId: String(widget.server_id),
    tools: grantedTools,
    capabilities: grantedCapabilities,
    permissions: grantedPermissions,
  })

  return {
    ok: true,
    value: {
      token,
      widgetId,
      approvedHtmlHash,
      capabilities: buildHostCapabilities(grantedCapabilities, grantedPermissions),
      permissions: Object.fromEntries([...grantedPermissions].map((p) => [p, {}])),
      title: String(widget.tool_name),
      ...(cache?.get(widgetId) ? { coldMount: cache.get(widgetId)! } : {}),
    },
  }
}

export interface WidgetSummary {
  id: string
  serverId: string
  toolName: string
  resourceUri: string
  htmlHash: string
  approved: boolean
  /** Server republished since consent — surfaced as a re-consent badge (F9). */
  changedSinceApproval: boolean
  grantedTools: string[]
}

/** Everything the shell needs to list widgets, with approval state attached. */
export function listWidgets(store: Store): WidgetSummary[] {
  const summaries: WidgetSummary[] = []

  for (const server of store.listServers()) {
    for (const widget of store.listWidgetsForServer(server.id)) {
      const id = String(widget.id)
      const approval = store.getApproval(id)
      const htmlHash = String(widget.html_hash)

      summaries.push({
        id,
        serverId: server.id,
        toolName: String(widget.tool_name),
        resourceUri: String(widget.resource_uri),
        htmlHash,
        approved: approval !== null,
        changedSinceApproval:
          approval !== null && String(approval.approved_html_hash) !== htmlHash,
        grantedTools: store.listGrants(id, 'tool'),
      })
    }
  }

  return summaries
}
