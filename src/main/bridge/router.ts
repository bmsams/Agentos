/**
 * Bridge router — the one place a widget's request becomes an action.
 *
 * Every frame passes the same ordered gauntlet, and the order matters:
 *
 *   1. Resolve the mount token. An unknown token is refused before anything
 *      else is even parsed.
 *   2. Method allowlist (F21).
 *   3. Capability grant for methods that need one — checked against the *stored*
 *      grants, not against what was advertised at handshake, so revoking a grant
 *      takes effect on the next call rather than the next mount.
 *   4. Per-method policy (F3, F18, F19, F20, F25).
 *   5. Rate limit (F10).
 *   6. Execute against the widget's own session, and only its own.
 *   7. Audit, with values redacted (F8).
 *
 * Denials are audited exactly like successes. A refused call that leaves no
 * trace is indistinguishable from a call that never happened, which is the
 * opposite of what an audit log is for.
 */
import {
  checkMethodAllowed,
  checkToolCall,
  checkOpenLink,
  checkDownload,
  checkContextUpdate,
  checkDisplayMode,
  METHOD_CAPABILITY,
  PERMISSION_DENIED,
  RATE_LIMITED,
  type Decision,
} from './policy.js'
import { TokenBucket } from './rateLimit.js'
import { redactParams } from '../audit/redact.js'
import type { MountRegistry, MountRecord } from './mounts.js'
import type { Store } from '../store/db.js'
import type { SessionManager } from '../mcp/sessionManager.js'
import type { ResultCache } from '../resultCache.js'
import type { TelemetryRegistry } from '../telemetry.js'

export interface BridgeFrame {
  method: string
  params?: unknown
}

export type BridgeResult =
  | { ok: true; result: unknown }
  | { ok: false; error: { code: number; message: string } }

/**
 * Actions the router cannot complete alone because they need the user.
 *
 * Returned to the caller rather than performed here: opening a link and writing
 * a file both require a confirmation the main process must drive, and burying
 * that inside the router would make it easy to add a code path that skips it.
 */
export interface HostActions {
  /**
   * Confirm a server before it is stored (F7).
   *
   * A stdio spec is a command line the host will spawn on every start, forever.
   * The exact command must be shown before it is written, because after that
   * the only protection is the HMAC — which detects later tampering, not a
   * command the user waved through.
   */
  confirmServerSpec(name: string, transport: unknown): Promise<boolean>
  confirmAndOpenLink(url: string, mount: MountRecord): Promise<boolean>
  confirmAndDownload(
    embedded: Array<{ mimeType: string; bytes: number }>,
    contents: unknown,
    mount: MountRecord,
  ): Promise<boolean>
  setDisplayMode(mount: MountRecord, mode: string, requiresHostBanner: boolean): Promise<void>
  /** Surface widget-authored text in a host-rendered inbox. Never executed. */
  deliverMessage(mount: MountRecord, params: unknown): Promise<void>
}

export class BridgeRouter {
  readonly #mounts: MountRegistry
  readonly #sessions: SessionManager
  readonly #store: Store
  readonly #actions: HostActions
  readonly #bucket: TokenBucket
  readonly #results: ResultCache | undefined
  readonly #telemetry: TelemetryRegistry | undefined

  constructor(
    mounts: MountRegistry,
    sessions: SessionManager,
    store: Store,
    actions: HostActions,
    bucket = new TokenBucket(),
    results?: ResultCache,
    telemetry?: TelemetryRegistry,
  ) {
    this.#mounts = mounts
    this.#sessions = sessions
    this.#store = store
    this.#actions = actions
    this.#bucket = bucket
    this.#results = results
    this.#telemetry = telemetry
  }

  async handle(token: unknown, frame: unknown): Promise<BridgeResult> {
    const mount = this.#mounts.resolve(token)
    if (!mount) {
      // No widget id to attribute this to — that is itself the finding.
      this.#store.appendAudit({
        direction: 'app->host',
        method: 'unknown',
        paramsRedacted: '"unresolvable mount token"',
        outcome: 'denied',
      })
      return this.#error(PERMISSION_DENIED, 'unknown or expired mount')
    }

    if (typeof frame !== 'object' || frame === null || typeof (frame as BridgeFrame).method !== 'string') {
      return this.#deny(mount, 'malformed', undefined, 'malformed frame', PERMISSION_DENIED)
    }
    const { method, params } = frame as BridgeFrame

    // Any frame proves the view completed its handshake; nothing can be sent
    // before `ui/initialize` resolves.
    this.#telemetry?.noteFrame(mount.widgetId)

    const allowed = checkMethodAllowed(method)
    if (!allowed.allow) return this.#deny(mount, method, params, allowed.reason, allowed.code)

    // Grants are read fresh on every call. Reading the capability set captured
    // at mount time would mean a revocation did not bite until remount.
    const capability = METHOD_CAPABILITY[method]
    if (capability && !this.#store.hasGrant(mount.widgetId, 'capability', capability)) {
      return this.#deny(mount, method, params, `capability "${capability}" is not granted`, PERMISSION_DENIED)
    }

    if (!this.#bucket.take(mount.widgetId)) {
      return this.#deny(mount, method, params, 'rate limit exceeded', RATE_LIMITED)
    }

    try {
      return await this.#dispatch(mount, method, params)
    } catch (error) {
      this.#store.appendAudit({
        sessionId: mount.serverId,
        widgetId: mount.widgetId,
        direction: 'app->host',
        method,
        paramsRedacted: redactParams(params),
        outcome: 'error',
      })
      return this.#error(PERMISSION_DENIED, error instanceof Error ? error.message : String(error))
    }
  }

  async #dispatch(mount: MountRecord, method: string, params: unknown): Promise<BridgeResult> {
    switch (method) {
      case 'ping':
        return this.#ok(mount, method, params, {})

      case 'tools/call':
        return this.#toolCall(mount, method, params)

      case 'resources/read': {
        const session = this.#requireSession(mount)
        const result = await session.client.readResource(params as { uri: string })
        return this.#ok(mount, method, params, result)
      }

      case 'ui/open-link': {
        const url = (params as { url?: unknown } | undefined)?.url
        const decision = checkOpenLink(url)
        if (!decision.allow) return this.#deny(mount, method, params, decision.reason, decision.code)

        const confirmed = await this.#actions.confirmAndOpenLink(decision.value.url, mount)
        if (!confirmed) return this.#deny(mount, method, params, 'user declined', PERMISSION_DENIED)
        return this.#ok(mount, method, params, {})
      }

      case 'ui/download-file': {
        const contents = (params as { contents?: unknown } | undefined)?.contents
        const decision = checkDownload(contents)
        if (!decision.allow) return this.#deny(mount, method, params, decision.reason, decision.code)

        const confirmed = await this.#actions.confirmAndDownload(decision.value.embedded, contents, mount)
        if (!confirmed) return this.#ok(mount, method, params, { isError: true })
        return this.#ok(mount, method, params, {})
      }

      case 'ui/update-model-context': {
        const decision = checkContextUpdate((params as { content?: unknown } | undefined)?.content)
        if (!decision.allow) return this.#deny(mount, method, params, decision.reason, decision.code)

        // Quarantined with its origin. Nothing here reaches a model without a
        // person moving it (F18, and F15's constraints made concrete).
        this.#store.quarantineContext({
          widgetId: mount.widgetId,
          serverId: mount.serverId,
          content: decision.value.content,
        })
        return this.#ok(mount, method, params, {})
      }

      case 'ui/message': {
        await this.#actions.deliverMessage(mount, params)
        return this.#ok(mount, method, params, {})
      }

      case 'ui/request-display-mode': {
        const decision = checkDisplayMode((params as { mode?: unknown } | undefined)?.mode)
        if (!decision.allow) return this.#deny(mount, method, params, decision.reason, decision.code)

        await this.#actions.setDisplayMode(mount, decision.value.mode, decision.value.requiresHostBanner)
        return this.#ok(mount, method, params, { mode: decision.value.mode })
      }

      case 'ui/notifications/size-changed': {
        // Clamped and rate-limited in the registry (F22). A view driving the
        // grid by spamming resizes gets its notifications dropped, not honored.
        const size = params as { width?: unknown; height?: unknown } | undefined
        this.#telemetry?.noteSize(mount.widgetId, size?.width, size?.height)
        return this.#ok(mount, method, params, {})
      }

      case 'notifications/message':
        // Already counted against the rate budget above; recorded and dropped.
        return this.#ok(mount, method, params, {})

      case 'ui/initialize':
        // Answered by AppBridge in the renderer; it never reaches main.
        return this.#deny(mount, method, params, 'handshake is not routable', PERMISSION_DENIED)

      default:
        return this.#deny(mount, method, params, 'unroutable method', PERMISSION_DENIED)
    }
  }

  async #toolCall(mount: MountRecord, method: string, params: unknown): Promise<BridgeResult> {
    const name = (params as { name?: unknown } | undefined)?.name
    if (typeof name !== 'string') {
      return this.#deny(mount, method, params, 'tool name is required', PERMISSION_DENIED)
    }

    const session = this.#requireSession(mount)
    const { tools } = await session.client.listTools()
    const tool = tools.find((candidate) => candidate.name === name)

    const decision = checkToolCall(name, {
      serverToolNames: new Set(tools.map((t) => t.name)),
      grantedTools: mount.tools,
      visibility: (tool?._meta as { ui?: { visibility?: string[] } } | undefined)?.ui?.visibility,
      // Anything arriving through this router came from a widget. A
      // user-initiated call enters via host UI and does not pass through here.
      userInitiated: false,
    })
    if (!decision.allow) return this.#deny(mount, method, params, decision.reason, decision.code)

    const call = params as { name: string; arguments?: Record<string, unknown> }
    const result = await session.client.callTool(call)

    // Remember the latest successful call so a remount can render immediately
    // (F5). In memory only -- the persistent, encrypted cache is P5 (F4).
    this.#results?.put(mount.widgetId, {
      toolName: name,
      arguments: call.arguments ?? {},
      result,
    })

    return this.#ok(mount, method, params, result)
  }

  /** Invariant 1: a widget's traffic reaches its own session and no other. */
  #requireSession(mount: MountRecord) {
    const session = this.#sessions.get(mount.serverId)
    if (!session || session.state !== 'ready') {
      throw new Error(`session for ${mount.serverId} is not ready`)
    }
    return session
  }

  #ok(mount: MountRecord, method: string, params: unknown, result: unknown): BridgeResult {
    this.#store.appendAudit({
      sessionId: mount.serverId,
      widgetId: mount.widgetId,
      direction: 'app->host',
      method,
      paramsRedacted: redactParams(params),
      outcome: 'ok',
    })
    return { ok: true, result }
  }

  #deny(
    mount: MountRecord,
    method: string,
    params: unknown,
    reason: string,
    code: number,
  ): BridgeResult {
    this.#store.appendAudit({
      sessionId: mount.serverId,
      widgetId: mount.widgetId,
      direction: 'app->host',
      method,
      paramsRedacted: redactParams(params),
      outcome: 'denied',
    })
    return this.#error(code, reason)
  }

  #error(code: number, message: string): BridgeResult {
    return { ok: false, error: { code, message } }
  }
}
