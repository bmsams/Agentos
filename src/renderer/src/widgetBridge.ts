/**
 * Renderer-side bridge host.
 *
 * `AppBridge` must run here because `PostMessageTransport` needs
 * `iframe.contentWindow`. The rule that keeps main authoritative anyway:
 *
 *   **The bridge is constructed with no MCP client.**
 *
 * That is not a stylistic choice. `AppBridge.connect()` assigns its own
 * auto-proxy handlers — `this.oncalltool = ... this._client.request(...)` —
 * *inside* connect, before `super.connect()`. Handlers installed beforehand are
 * silently overwritten, which would defeat the tools/call gate while looking
 * entirely correct at the call site. The whole block is guarded by
 * `if (this._client)`, so passing no client disables auto-proxy wholesale.
 *
 * The consequence is the property we want: this renderer holds no MCP client
 * and cannot reach a session even in principle. Every handler below is an IPC
 * forward, and main decides.
 */
import { AppBridge, PostMessageTransport } from '@modelcontextprotocol/ext-apps/app-bridge'
import type { Client } from '@modelcontextprotocol/sdk/client/index.js'

const HOST_INFO = { name: 'agentos-dashboard', version: '0.1.0' } as const

interface BridgeResponse {
  ok: boolean
  result?: unknown
  error?: { code: number; message: string }
}

interface HostApi {
  bridgeRequest(token: string, frame: { method: string; params?: unknown }): Promise<BridgeResponse>
}

function hostApi(): HostApi {
  const api = (globalThis as { host?: HostApi }).host
  if (!api) throw new Error('preload bridge is unavailable')
  return api
}

/**
 * Forward one frame to main and unwrap its verdict.
 *
 * A denial comes back as a rejected promise so the SDK turns it into a proper
 * JSON-RPC error for the view — a widget should be told it was refused, not
 * left waiting.
 */
async function forward(token: string, method: string, params: unknown): Promise<unknown> {
  const response = await hostApi().bridgeRequest(token, { method, params })
  if (!response.ok) {
    const error = new Error(response.error?.message ?? 'denied') as Error & { code?: number }
    error.code = response.error?.code
    throw error
  }
  return response.result
}

export interface MountedBridge {
  bridge: AppBridge
  close(): Promise<void>
}

/**
 * A cached tool result replayed into a widget at mount (F5).
 *
 * The dashboard inverts the MCP Apps lifecycle: chat hosts render a view after
 * a tool result exists, but a dashboard needs the view up before the user has
 * invoked anything. Cold mount synthesizes the pair a view would normally
 * receive.
 */
export interface ColdMountPayload {
  toolName: string
  arguments?: Record<string, unknown>
  result: unknown
  /** When the cached result was produced, so the view can show staleness. */
  ts?: number
}

/**
 * Attach a bridge to a loaded widget iframe.
 *
 * @param capabilities the host capabilities for *this* widget, derived from its
 *   grants. A capability the user withheld is never advertised, so a
 *   well-behaved view will not attempt it and a hostile one is refused anyway.
 */
export async function attachBridge(
  iframe: HTMLIFrameElement,
  token: string,
  capabilities: Record<string, unknown>,
  coldMount?: ColdMountPayload,
): Promise<MountedBridge> {
  const view = iframe.contentWindow
  if (!view) throw new Error('iframe has no content window')

  // No client — see the module comment. The cast is required because the SDK
  // types the parameter as Client while its implementation guards on falsiness.
  const bridge = new AppBridge(null as unknown as Client, HOST_INFO, capabilities)

  bridge.oncalltool = (params) => forward(token, 'tools/call', params) as Promise<never>
  bridge.onreadresource = (params) => forward(token, 'resources/read', params) as Promise<never>
  bridge.onopenlink = async (params) => (await forward(token, 'ui/open-link', params)) as never
  bridge.ondownloadfile = async (params) => (await forward(token, 'ui/download-file', params)) as never
  bridge.onmessage = async (params) => (await forward(token, 'ui/message', params)) as never
  bridge.onupdatemodelcontext = async (params) =>
    (await forward(token, 'ui/update-model-context', params)) as never

  // Must be assigned explicitly: the AppBridge constructor installs a default
  // ui/request-display-mode handler that answers "inline" unconditionally, so
  // without this the method is answered before our gate ever runs (F19).
  bridge.onrequestdisplaymode = async (params) =>
    (await forward(token, 'ui/request-display-mode', params)) as never

  // The host owns layout, so a reported size is a request it clamps (F22).
  bridge.onsizechange = (params) => {
    void forward(token, 'ui/notifications/size-changed', params).catch(() => undefined)
  }

  bridge.onloggingmessage = (params) => {
    // Counted against the widget's rate budget in main, then dropped (F10/F12).
    void forward(token, 'notifications/message', params).catch(() => undefined)
  }

  if (coldMount) {
    // Ordering is the whole of this (F5).
    //
    // `toolresult` is one of the SDK's ONE_SHOT_EVENTS, and it warns that a
    // handler registered after the handshake "may have already missed" the
    // notification. So the synthesized pair must go out *after* the view sends
    // `ui/notifications/initialized`, never at transport-connect — sending it
    // eagerly would drop it for every view that follows the SDK's own guidance
    // to register handlers before connect().
    bridge.oninitialized = () => {
      bridge.sendToolInput({ arguments: coldMount.arguments ?? {} })
      bridge.sendToolResult(coldMount.result as never)
    }
  }

  // Both arguments are the view window: the target to post to, and the source
  // to validate against. The SDK drops any message whose event.source is not
  // this window, which is the source-not-origin check a sandboxed iframe needs
  // — its origin is the string "null" and authenticates nothing.
  const transport = new PostMessageTransport(view, view)
  await bridge.connect(transport)

  return {
    bridge,
    async close() {
      await bridge.close().catch(() => undefined)
    },
  }
}
