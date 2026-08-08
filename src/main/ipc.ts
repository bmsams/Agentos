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
import { buildConsentRequest, applyConsent, type ConsentDecision } from './consent.js'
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

  ipcMain.handle('servers:add', async (_event, spec: { name: string; transport: Transport }) => {
    const host = getHost()
    if (!host) return { ok: false, reason: 'host not ready' }
    if (host.vaultUnavailableReason) {
      // Adding a server means storing a signed spec. Without a vault the
      // signature is meaningless, and the row would later read as tampered (F7).
      return { ok: false, reason: host.vaultUnavailableReason }
    }
    if (typeof spec?.name !== 'string' || !spec.name.trim()) {
      return { ok: false, reason: 'a name is required' }
    }
    if (spec.transport?.kind === 'stdio' && !spec.transport.command?.trim()) {
      return { ok: false, reason: 'a command is required' }
    }
    if (spec.transport?.kind === 'http') {
      try {
        const url = new URL(spec.transport.url)
        // https everywhere except loopback. Requiring https unconditionally
        // looked prudent and would have rejected every official MCP Apps
        // example server -- they all serve http://localhost. Loopback traffic
        // does not cross a network where it could be intercepted, so the rule
        // that protects remote servers only costs usability here.
        const loopback = url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]'
        if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
          return { ok: false, reason: 'remote server URLs must be https (http is allowed for localhost only)' }
        }
      } catch {
        return { ok: false, reason: 'that is not a valid URL' }
      }
    }

    // The moment a command line becomes something this host will execute. Shown
    // in full, and refusable, before anything is written (F7).
    const confirmed = await host.actions.confirmServerSpec(spec.name, spec.transport)
    if (!confirmed) return { ok: false, reason: 'cancelled' }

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

  ipcMain.handle('widgets:consentInfo', async (_event, widgetId: unknown) => {
    const host = getHost()
    if (!host || typeof widgetId !== 'string') return { ok: false, reason: 'host not ready' }

    const widget = host.store.getWidget(widgetId)
    if (!widget) return { ok: false, reason: 'no such widget' }

    try {
      const session = await host.sessions.connect(String(widget.server_id))
      const request = await buildConsentRequest(host.store, session, widgetId)
      return request ? { ok: true, request } : { ok: false, reason: 'no such widget' }
    } catch (error) {
      return { ok: false, reason: error instanceof Error ? error.message : String(error) }
    }
  })

  ipcMain.handle('widgets:approve', async (_event, decision: ConsentDecision) => {
    const host = getHost()
    if (!host) return { ok: false, reason: 'host not ready' }

    const widget = host.store.getWidget(decision.widgetId)
    if (!widget) return { ok: false, reason: 'no such widget' }

    try {
      // Rebuild the request rather than trusting the renderer's copy. The
      // renderer sends *selections*; what those select from is main's business,
      // so a tampered sheet cannot approve a CSP domain that was rejected or a
      // tool the server never offered.
      const session = await host.sessions.connect(String(widget.server_id))
      const request = await buildConsentRequest(host.store, session, decision.widgetId)
      if (!request) return { ok: false, reason: 'no such widget' }

      const offeredTools = new Set(request.tools.map((tool) => tool.name))
      applyConsent(host.store, request, {
        ...decision,
        tools: decision.tools.filter((name) => offeredTools.has(name)),
        permissions: decision.permissions.filter((p) => request.requestedPermissions.includes(p)),
      })

      // Re-consent invalidates any live mount and any replayable result: the
      // grants behind them may have just narrowed.
      host.mounts.unmountWidget(decision.widgetId)
      host.results.forget(decision.widgetId)

      return { ok: true }
    } catch (error) {
      return { ok: false, reason: error instanceof Error ? error.message : String(error) }
    }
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
