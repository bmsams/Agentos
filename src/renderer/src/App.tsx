/**
 * Dashboard shell.
 *
 * Thin on purpose — the grid library, layout persistence and styling are P5/P6.
 * What matters now is that the mount path is *real*: this component is the
 * first caller `WidgetFrame` has ever had, so the renderer-side bridge stops
 * being code that only typechecks.
 *
 * The shell owns all chrome. Widgets render inside frames and never outside
 * them, which is the property F19's banner depends on.
 */
import { useCallback, useEffect, useState } from 'react'
import { WidgetFrame } from './WidgetFrame.js'
import { host, type MountDescriptor, type ServerSummary, type WidgetSummary } from './hostApi.js'

export function App(): React.JSX.Element {
  const [servers, setServers] = useState<ServerSummary[]>([])
  const [widgets, setWidgets] = useState<WidgetSummary[]>([])
  const [mounted, setMounted] = useState<MountDescriptor[]>([])
  const [vaultReason, setVaultReason] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)

  const refresh = useCallback(async () => {
    const [serverList, widgetList] = await Promise.all([host().servers.list(), host().widgets.list()])
    setServers(serverList.servers)
    setVaultReason(serverList.vaultUnavailableReason)
    setWidgets(widgetList.widgets)
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  const discover = useCallback(
    async (serverId: string) => {
      const result = await host().servers.discover(serverId)
      setNotice(result.ok ? null : (result.reason ?? 'discovery failed'))
      await refresh()
    },
    [refresh],
  )

  const mount = useCallback(async (widgetId: string) => {
    const result = await host().widgets.mount(widgetId)
    if (!result.ok) {
      // The expected reason today is "widget has not been approved" — the
      // consent sheet is what will clear it.
      setNotice(result.reason)
      return
    }
    setMounted((current) => [...current, result.value])
  }, [])

  const unmount = useCallback(async (token: string) => {
    await host().widgets.unmount(token)
    setMounted((current) => current.filter((m) => m.token !== token))
  }, [])

  return (
    <main style={{ fontFamily: 'system-ui', padding: 16, display: 'grid', gap: 16 }}>
      <h1 style={{ margin: 0, fontSize: 20 }}>MCP Dashboard</h1>

      {vaultReason && (
        // Not an error banner for a transient failure: without a keychain no
        // server will start at all, and the reason has to be visible rather
        // than presenting as "nothing works".
        <div role="alert" style={{ padding: 12, border: '1px solid #b45309', borderRadius: 6 }}>
          <strong>Servers are disabled.</strong> {vaultReason}
        </div>
      )}

      {notice && (
        <div role="status" style={{ padding: 12, border: '1px solid #64748b', borderRadius: 6 }}>
          {notice}
        </div>
      )}

      <section>
        <h2 style={{ fontSize: 16 }}>Servers</h2>
        {servers.length === 0 && <p>No servers configured yet.</p>}
        <ul>
          {servers.map((server) => (
            <li key={server.id}>
              {server.name}{' '}
              {server.integrity === 'tampered' && (
                <strong style={{ color: '#b91c1c' }}>
                  — stored command does not match what was approved
                </strong>
              )}
              {server.versionPin === null && <em> — unpinned version</em>}{' '}
              <button onClick={() => void discover(server.id)}>Discover widgets</button>
            </li>
          ))}
        </ul>
      </section>

      <section>
        <h2 style={{ fontSize: 16 }}>Available widgets</h2>
        {widgets.length === 0 && <p>Nothing discovered yet.</p>}
        <ul>
          {widgets.map((widget) => (
            <li key={widget.id}>
              {widget.toolName} <code>{widget.resourceUri}</code>
              {!widget.approved && <em> — not approved</em>}
              {widget.changedSinceApproval && (
                <strong style={{ color: '#b45309' }}> — server changed this widget, review needed</strong>
              )}{' '}
              <button onClick={() => void mount(widget.id)} disabled={!widget.approved}>
                Mount
              </button>
            </li>
          ))}
        </ul>
      </section>

      <section>
        <h2 style={{ fontSize: 16 }}>Dashboard</h2>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(360px, 1fr))', gap: 12 }}>
          {mounted.map((descriptor) => (
            <div key={descriptor.token} style={{ border: '1px solid #cbd5e1', borderRadius: 6, height: 320 }}>
              {/* Host-owned chrome. A widget never paints this row. */}
              <div style={{ display: 'flex', justifyContent: 'space-between', padding: '4px 8px', borderBottom: '1px solid #cbd5e1' }}>
                <span>{descriptor.title}</span>
                <button onClick={() => void unmount(descriptor.token)}>Close</button>
              </div>
              <div style={{ height: 'calc(100% - 33px)' }}>
                <WidgetFrame
                  mountToken={descriptor.token}
                  approvedHtmlHash={descriptor.approvedHtmlHash}
                  capabilities={descriptor.capabilities}
                  permissions={descriptor.permissions}
                  title={descriptor.title}
                  coldMount={descriptor.coldMount}
                  onError={(error) => setNotice(`Widget bridge failed: ${String(error)}`)}
                />
              </div>
            </div>
          ))}
        </div>
      </section>
    </main>
  )
}
