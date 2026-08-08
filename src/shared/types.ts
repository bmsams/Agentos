/**
 * Core domain types for the MCP Dashboard Host.
 *
 * Where the MCP Apps extension already defines a shape, we import it from
 * `@modelcontextprotocol/ext-apps` rather than restating it — the SDK ships
 * generated types and zod schemas derived from the spec, and a hand-written
 * copy would drift. We only define what is ours: persistence, grants, and the
 * host's own scheduling model.
 */
import type {
  McpUiResourceCsp,
  McpUiResourcePermissions,
} from '@modelcontextprotocol/ext-apps/app-bridge'

export type Transport =
  | { kind: 'stdio'; command: string; args: string[]; env?: Record<string, string> }
  | { kind: 'http'; url: string }

export interface ServerRecord {
  id: string
  name: string
  transport: Transport
  /** Package version or content hash. NULL/undefined is flagged in the UI (F7). */
  versionPin?: string
  enabled: boolean
  createdAt: number
}

/**
 * A widget as discovered from a server.
 *
 * Note the absence of `sizeHint`: the spec has no such field (F22). Size is
 * reported by the view at runtime via `ui/notifications/size-changed`, and is
 * clamped and rate-limited by the host before it reaches the grid.
 */
export interface WidgetDescriptor {
  id: string
  serverId: string
  toolName: string
  /** `ui://…` per spec. */
  resourceUri: string
  /** sha256 of the fetched HTML template; addressable at `app://widget/{hash}`. */
  htmlHash: string
  csp: McpUiResourceCsp
  permissions: McpUiResourcePermissions
  /** Whether the server currently prefers a visible border (`_meta.ui.prefersBorder`). */
  prefersBorder?: boolean
}

/**
 * What the user actually consented to. The pin is the *tuple* — any element
 * changing re-triggers consent (F2, F9). A mounted widget keeps running the
 * approved bytes until it is remounted.
 */
export interface WidgetApproval {
  widgetId: string
  approvedHtmlHash: string
  approvedCsp: McpUiResourceCsp
  /** sha256 per granted tool definition, so a silent schema swap is detectable. */
  approvedToolSchemaHashes: Record<string, string>
  approvedAt: number
}

/**
 * `subscribe` is deliberately host-side (F21): `resources/subscribe` is not an
 * app→host method in the spec, so the Scheduler subscribes on the server
 * session and pushes updates into the view as a synthesized tool result.
 */
export type RefreshPolicy =
  | { mode: 'subscribe'; resourceUri: string }
  /** Widget drives its own refresh via a `visibility:["app"]` tool. */
  | { mode: 'apppoll'; tool: string; intervalS: number }
  /** Host synthesizes the call. Opt-in only, 60s floor, budgeted (F3, F14). */
  | { mode: 'hostpoll'; tool: string; intervalS: number }
  | { mode: 'manual' }

/**
 * Host capabilities the user can grant per widget. These map onto
 * `McpUiHostCapabilities`, which is how the SDK negotiates with the view —
 * so a withheld grant is not merely unenforced, it is never advertised.
 */
export type CapabilityGrant =
  | 'openLinks'
  | 'downloadFile'
  | 'message'
  | 'updateModelContext'
  | 'displayMode'
  | 'logging'

/** Maps to the iframe `allow` attribute via `buildAllowAttribute` (F23). */
export type PermissionGrant = 'camera' | 'microphone' | 'geolocation' | 'clipboardWrite'

export type GrantKind = 'tool' | 'autopoll' | 'domain' | 'intent_link' | 'capability' | 'permission'

export interface Grant {
  widgetId: string
  kind: GrantKind
  value: string
  grantedAt: number
}

/** Cross-widget composition, host-mediated (F6). */
export interface IntentLink {
  fromWidget: string
  toWidget: string
  /** JSON Schema hash of the allowed payload. Constrains shape, never content. */
  schemaHash: string
  grantedAt: number
  expiresAt: number
}

/**
 * Provenance for anything a widget pushes toward model context (F18/F15).
 * Nothing carrying this is auto-promoted, and it never crosses a server
 * boundary — the command bar's binding constraints, enforced before the
 * command bar exists.
 */
export interface QuarantinedContext {
  widgetId: string
  serverId: string
  content: string
  receivedAt: number
  promoted: false
}

export type SessionState =
  | 'disconnected'
  | 'connecting'
  | 'ready'
  | 'backoff'
  /** Sustained transport-level overflow. User-visible, manual resume (F10). */
  | 'quarantined'
  /** `servers.spec` HMAC mismatch — refuse to spawn (F7). */
  | 'tampered'

export type WidgetState =
  | 'unmounted'
  | 'handshake'
  | 'live'
  /** Cold-mount handshake timed out; fall back to render-on-manual-invoke (F5). */
  | 'degraded'
  | 'suspended'
  | 'stale'
  | 'backoff'

export interface AuditEntry {
  seq: number
  ts: number
  sessionId: string | null
  widgetId: string | null
  direction: 'app->host' | 'host->app' | 'host->server' | 'server->host' | 'host'
  method: string
  /** Param *keys* and value hashes only. Values are never stored (F8). */
  paramsRedacted: string
  outcome: 'ok' | 'denied' | 'error'
}
