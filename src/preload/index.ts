/**
 * Preload — the only bridge between the renderer and the host.
 *
 * Two rules govern this file:
 *
 *   1. **Widget iframes get no preload.** This script runs in the dashboard
 *      renderer only. A widget's sole capability is the MessagePort handed to
 *      it after load, and nothing here is reachable from inside one.
 *
 *   2. **The renderer is never the authority.** Everything exposed below is a
 *      request, not a permission. Main re-resolves the mount token and
 *      re-checks grants on every call, so a compromised renderer can ask for
 *      things it will not receive.
 */
import { contextBridge, ipcRenderer } from 'electron'

/**
 * An opaque, main-minted handle for one widget mount.
 *
 * The renderer cannot construct one and cannot inspect what it authorizes; it
 * only passes it back. Main resolves it to (widgetId, sessionId, grants).
 */
export type MountToken = string & { readonly __brand: 'MountToken' }

/**
 * Report what this renderer is actually running under (F11, side two).
 *
 * Sent before anything else, because main refuses to mount widget frames until
 * it arrives. `process.sandboxed` and `process.contextIsolated` are observed
 * facts about this context rather than a copy of the config we hoped for.
 */
function reportHardeningState(): void {
  void ipcRenderer.invoke('host:hardening-report', {
    sandboxed: process.sandboxed,
    contextIsolated: process.contextIsolated,
    // In a correctly isolated world this throws or is undefined. If it
    // resolves to a function, Node reached the renderer.
    nodeReachable: typeof (globalThis as { require?: unknown }).require === 'function',
  })
}

reportHardeningState()

const api = {
  /** Fires when main has something for the dashboard shell to render. */
  onHostEvent(handler: (event: unknown) => void): () => void {
    const listener = (_e: Electron.IpcRendererEvent, payload: unknown): void => handler(payload)
    ipcRenderer.on('host:event', listener)
    return () => ipcRenderer.off('host:event', listener)
  },

  /**
   * Forward one JSON-RPC frame from a widget toward its server.
   *
   * The widgetId is *not* taken from the renderer's word for it — the token is
   * the identity, and main derives everything else from it.
   */
  bridgeRequest(token: MountToken, frame: unknown): Promise<unknown> {
    return ipcRenderer.invoke('bridge:request', token, frame)
  },

  dashboard: {
    list: (): Promise<unknown> => ipcRenderer.invoke('dashboard:list'),
    listServers: (): Promise<unknown> => ipcRenderer.invoke('servers:list'),
  },
} as const

export type HostApi = typeof api

contextBridge.exposeInMainWorld('host', api)
