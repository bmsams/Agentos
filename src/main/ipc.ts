/**
 * The IPC surface, in one place.
 *
 * Extracted from `index.ts` so the e2e harness registers the *same* handlers
 * the application does. A harness with its own parallel copy would drift, and
 * the drift would live exactly where the authority checks are.
 *
 * Every handler that touches a widget goes through the router or `mountWidget`,
 * both of which re-derive authority from main's own tables. The renderer's word
 * for which widget it is speaking for is never taken.
 */
import { ipcMain } from 'electron'
import { mountWidget, listWidgets } from './mount.js'
import type { Host } from './host.js'
import type { Transport } from '../shared/types.js'

export function registerHostIpc(getHost: () => Host | null): void {
  ipcMain.handle('bridge:request', async (_event, token: unknown, frame: unknown) => {
    const host = getHost()
    if (!host) return { ok: false, error: { code: -32603, message: 'host not ready' } }
    return host.router.handle(token, frame)
  })

  ipcMain.handle('servers:list', () => {
    const host = getHost()
    if (!host) return { servers: [], vaultUnavailableReason: 'host not ready' }
    return { servers: host.store.listServers(), vaultUnavailableReason: host.vaultUnavailableReason }
  })

  ipcMain.handle('servers:add', (_event, spec: { name: string; transport: Transport }) => {
    const host = getHost()
    if (!host) return { ok: false, reason: 'host not ready' }
    if (host.vaultUnavailableReason) {
      // Adding a server means storing a signed spec. Without a vault the
      // signature is meaningless, and the row would later read as tampered (F7).
      return { ok: false, reason: host.vaultUnavailableReason }
    }
    return { ok: true, server: host.store.addServer({ name: spec.name, transport: spec.transport }) }
  })

  ipcMain.handle('servers:discover', async (_event, serverId: string) => {
    const host = getHost()
    if (!host) return { ok: false, reason: 'host not ready' }
    try {
      const session = await host.sessions.connect(serverId)
      return { ok: true, report: await host.registry.discover(session) }
    } catch (error) {
      return { ok: false, reason: error instanceof Error ? error.message : String(error) }
    }
  })

  ipcMain.handle('widgets:list', () => {
    const host = getHost()
    return { widgets: host ? listWidgets(host.store) : [] }
  })

  ipcMain.handle('widgets:mount', (_event, widgetId: unknown) => {
    const host = getHost()
    if (!host) return { ok: false, reason: 'host not ready' }
    if (typeof widgetId !== 'string') return { ok: false, reason: 'widgetId must be a string' }
    return mountWidget(host.store, host.mounts, widgetId, host.results)
  })

  ipcMain.handle('widgets:unmount', (_event, token: unknown) => {
    const host = getHost()
    if (host && typeof token === 'string') host.mounts.unmount(token)
    return { ok: true }
  })

  ipcMain.handle('dashboard:list', () => ({ dashboards: [] }))
}
