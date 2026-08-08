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
import { ConsentSheet } from './ConsentSheet.js'
import { AddServerForm } from './AddServerForm.js'
import {
  host,
  type ConsentDecision,
  type ConsentRequest,
  type MountDescriptor,
  type ServerSummary,
  type WidgetSummary,
} from './hostApi.js'

export function App(): React.JSX.Element {
  const [servers, setServers] = useState<ServerSummary[]>([])
  const [widgets, setWidgets] = useState<WidgetSummary[]>([])
  const [mounted, setMounted] = useState<MountDescriptor[]>([])
  const [vaultReason, setVaultReason] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const [consent, setConsent] = useState<ConsentRequest | null>(null)
  /** Set while a widget occupies the window; the banner must stay visible (F19). */
  const [fullscreen, setFullscreen] = useState<{ widgetId: string; mode: string } | null>(null)

  const refresh = useCallback(async () => {
    const [serverList, widgetList] = await Promise.all([host().servers.list(), host().widgets.list()])
    setServers(serverList.servers)
    setVaultReason(serverList.vaultUnavailableReason)
    setWidgets(widgetList.widgets)
  }, [])

  useEffect(() => {
    void refresh()
  }, [refresh])

  useEffect(() => {
    // Host-owned chrome for display-mode changes. A widget asks; the shell
    // decides how that looks, and the widget never paints this (F19).
    return host().onHostEvent((event) => {
      const payload = event as { type?: string; widgetId?: string; mode?: string; requiresHostBanner?: boolean }
      if (payload.type !== 'display-mode') return
      setFullscreen(
        payload.requiresHostBanner && payload.widgetId
          ? { widgetId: payload.widgetId, mode: payload.mode ?? 'fullscreen' }
          : null,
      )
    })
  }, [])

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

  const openConsent = useCallback(async (widgetId: string) => {
    const result = await host().widgets.consentInfo(widgetId)
    if (!result.ok || !result.request) {
      setNotice(result.reason ?? 'could not load consent details')
      return
    }
    setConsent(result.request)
  }, [])

  const approve = useCallback(
    async (decision: ConsentDecision) => {
      const result = await host().widgets.approve(decision)
      setConsent(null)
      setNotice(result.ok ? null : (result.reason ?? 'approval failed'))
      // Re-consent drops live mounts in main; drop our view of them too.
      setMounted([])
      await refresh()
    },
    [refresh],
  )

  const unmount = useCallback(async (token: string) => {
    await host().widgets.unmount(token)
    setMounted((current) => current.filter((m) => m.token !== token))
  }, [])

  return (
    <main style={{ fontFamily: 'system-ui', padding: 16, display: 'grid', gap: 16 }}>
      <h1 style={{ margin: 0, fontSize: 20 }}>MCP Dashboard</h1>

      {fullscreen && (
        // Non-overlayable by construction: it lives in the shell's DOM, outside
        // every widget frame, so a fullscreen widget cannot paint over it or
        // reproduce it convincingly (F19).
        <div
          role="alert"
          style={{
            position: 'fixed',
            top: 0,
            left: 0,
            right: 0,
            zIndex: 2000,
            background: '#1e293b',
            color: 'white',
            padding: '8px 12px',
            display: 'flex',
            justifyContent: 'space-between',
          }}
        >
          <span>
            <strong>{fullscreen.widgetId}</strong> is showing in {fullscreen.mode}. This bar is part
            of the dashboard, not the widget.
          </span>
          <button onClick={() => setFullscreen(null)}>Exit</button>
        </div>
      )}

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
        {servers.length === 0 && (
          <p>No servers yet. Add one below to get started.</p>
        )}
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
        <h3 style={{ fontSize: 14, marginBottom: 8 }}>Add a server</h3>
        <AddServerForm onAdded={() => void refresh()} disabledReason={vaultReason} />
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
              <button onClick={() => void openConsent(widget.id)}>
                {widget.approved ? 'Review' : 'Approve'}
              </button>{' '}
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
      {/*
        Queued behind the banner: a security dialog rendered while a widget owns
        the window is a dialog the widget can imitate. Held until the widget is
        back inline (F19).
      */}
      {consent && !fullscreen && (
        <ConsentSheet request={consent} onApprove={(d) => void approve(d)} onCancel={() => setConsent(null)} />
      )}
    </main>
  )
}
