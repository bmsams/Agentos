/**
 * The consent sheet.
 *
 * This is the root of trust for every other control in the host: F19's banner
 * exists to stop a widget imitating it, and F7's tamper alert shares its
 * surface. Three things it does that are easy to get wrong:
 *
 *   - **Server claims are labelled as claims.** `readOnlyHint` and
 *     `annotations.title` are chosen by the server author and cannot influence
 *     what is granted (F3). Shown, attributed, and never used as a default.
 *
 *   - **Refused CSP entries are visible.** `validateDeclaredCsp` has always
 *     returned them and nothing displayed them. A server asking for
 *     `evil.com;script-src *` is information the person deciding should have.
 *
 *   - **The un-pinnable part is stated.** An approved resource domain can serve
 *     script our hash pinning cannot cover. That is F2's accepted residual and
 *     the sheet says so rather than implying the pin covers everything.
 *
 * Nothing is pre-ticked. A sheet that arrives with grants already selected is a
 * sheet people click through.
 */
import { useState } from 'react'
import type { ConsentRequest } from './hostApi.js'

const CAPABILITIES: Array<{ id: string; label: string; risk: string }> = [
  { id: 'openLinks', label: 'Open links in your browser', risk: 'A link’s query string can carry data out. Each open is confirmed.' },
  { id: 'downloadFile', label: 'Save files', risk: 'Inline content only; links the host would fetch are refused.' },
  { id: 'message', label: 'Send messages to the host', risk: 'Text appears in a host-rendered inbox and is never executed.' },
  { id: 'updateModelContext', label: 'Add to model context', risk: 'Held in quarantine. Nothing reaches a model unless you promote it.' },
  { id: 'displayMode', label: 'Go fullscreen', risk: 'A host banner stays visible so a widget cannot imitate this dialog.' },
  { id: 'logging', label: 'Write to the host log', risk: 'Rate-limited and stored as text.' },
]

const PERMISSION_LABELS: Record<string, string> = {
  camera: 'Camera',
  microphone: 'Microphone',
  geolocation: 'Location',
  clipboardWrite: 'Write to clipboard',
}

export interface ConsentSheetProps {
  request: ConsentRequest
  onApprove: (decision: {
    widgetId: string
    tools: string[]
    capabilities: string[]
    permissions: string[]
    acceptCsp: boolean
  }) => void
  onCancel: () => void
}

export function ConsentSheet({ request, onApprove, onCancel }: ConsentSheetProps): React.JSX.Element {
  const [tools, setTools] = useState<Set<string>>(new Set())
  const [capabilities, setCapabilities] = useState<Set<string>>(new Set())
  const [permissions, setPermissions] = useState<Set<string>>(new Set())

  const toggle = (
    set: Set<string>,
    update: (next: Set<string>) => void,
    value: string,
  ): void => {
    const next = new Set(set)
    if (next.has(value)) next.delete(value)
    else next.add(value)
    update(next)
  }

  const rejected = Object.entries(request.csp.rejected).flatMap(([directive, entries]) =>
    entries.map((entry) => ({ directive, ...entry })),
  )
  const acceptedDomains = [
    ...request.csp.accepted.connect.map((d) => ({ d, use: 'network requests' })),
    ...request.csp.accepted.resource.map((d) => ({ d, use: 'scripts, styles, images' })),
    ...request.csp.accepted.frame.map((d) => ({ d, use: 'nested frames' })),
    ...request.csp.accepted.baseUri.map((d) => ({ d, use: 'base URI' })),
  ]

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={`Approve ${request.toolName}`}
      style={{
        position: 'fixed',
        inset: 0,
        background: 'rgba(0,0,0,0.45)',
        display: 'grid',
        placeItems: 'center',
        zIndex: 1000,
      }}
    >
      <div
        style={{
          background: 'white',
          borderRadius: 8,
          padding: 20,
          width: 'min(640px, 92vw)',
          maxHeight: '86vh',
          overflowY: 'auto',
          display: 'grid',
          gap: 16,
        }}
      >
        <header>
          <h2 style={{ margin: 0, fontSize: 18 }}>
            {request.isReconsent ? 'Review changes to' : 'Approve'} {request.toolName}
          </h2>
          <p style={{ margin: '4px 0 0', color: '#475569' }}>
            from <strong>{request.serverName}</strong> · <code>{request.resourceUri}</code>
          </p>
        </header>

        {request.isReconsent && (
          // A diff, not a fresh prompt. Re-asking the same undifferentiated
          // question is how people learn to click through (F9).
          <section style={{ border: '1px solid #b45309', borderRadius: 6, padding: 12 }}>
            <strong>What changed since you approved this</strong>
            <ul style={{ margin: '8px 0 0' }}>
              {request.changed.html && <li>The widget&rsquo;s code was replaced.</li>}
              {request.changed.csp && <li>The network domains it asks for changed.</li>}
              {request.changed.tools.map((tool) => (
                <li key={tool}>
                  The definition of <code>{tool}</code> changed.
                </li>
              ))}
              {!request.changed.html &&
                !request.changed.csp &&
                request.changed.tools.length === 0 && <li>Nothing material changed.</li>}
            </ul>
          </section>
        )}

        <section>
          <h3 style={{ fontSize: 14, margin: '0 0 8px' }}>Tools this widget may call</h3>
          {request.tools.map((tool) => (
            <label key={tool.name} style={{ display: 'block', marginBottom: 8 }}>
              <input
                type="checkbox"
                checked={tools.has(tool.name)}
                onChange={() => toggle(tools, setTools, tool.name)}
              />{' '}
              <code>{tool.name}</code>
              {!tool.appVisible && <em> — you must trigger this one yourself</em>}
              <div style={{ marginLeft: 22, color: '#475569', fontSize: 13 }}>
                {tool.description || 'No description.'}
                {tool.declaredReadOnly && (
                  // Attributed, not asserted. The hint is the server's claim and
                  // changes nothing about what this grant permits (F3).
                  <div>
                    <em>The server describes this as read-only. That is its claim, not a guarantee.</em>
                  </div>
                )}
              </div>
            </label>
          ))}
        </section>

        <section>
          <h3 style={{ fontSize: 14, margin: '0 0 8px' }}>Network access</h3>
          {acceptedDomains.length === 0 && <p style={{ margin: 0 }}>None requested.</p>}
          {acceptedDomains.length > 0 && (
            <ul style={{ margin: 0 }}>
              {acceptedDomains.map(({ d, use }) => (
                <li key={`${d}-${use}`}>
                  <code>{d}</code> — {use}
                </li>
              ))}
            </ul>
          )}

          {request.csp.allowsExternalScript && (
            <p style={{ border: '1px solid #b91c1c', borderRadius: 6, padding: 10, marginTop: 10 }}>
              <strong>This widget can load code from another server.</strong> We pin the
              widget&rsquo;s own code so it cannot change without asking you again, but code fetched
              from an approved domain is outside that pin and can change at any time.
            </p>
          )}

          {rejected.length > 0 && (
            <div style={{ marginTop: 10 }}>
              <strong>Refused ({rejected.length})</strong>
              <p style={{ margin: '4px 0', color: '#475569', fontSize: 13 }}>
                The server asked for these and we would not grant them.
              </p>
              <ul style={{ margin: 0 }}>
                {rejected.map((entry, index) => (
                  <li key={index}>
                    {/* Rendered as text. This string is attacker-chosen (F12). */}
                    <code>{entry.raw}</code> — {entry.reason}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>

        <section>
          <h3 style={{ fontSize: 14, margin: '0 0 8px' }}>What the widget may ask the host to do</h3>
          {CAPABILITIES.map((capability) => (
            <label key={capability.id} style={{ display: 'block', marginBottom: 6 }}>
              <input
                type="checkbox"
                checked={capabilities.has(capability.id)}
                onChange={() => toggle(capabilities, setCapabilities, capability.id)}
              />{' '}
              {capability.label}
              <div style={{ marginLeft: 22, color: '#475569', fontSize: 13 }}>{capability.risk}</div>
            </label>
          ))}
        </section>

        {request.requestedPermissions.length > 0 && (
          <section style={{ border: '1px solid #b91c1c', borderRadius: 6, padding: 12 }}>
            <h3 style={{ fontSize: 14, margin: '0 0 8px' }}>Device access requested</h3>
            <p style={{ margin: '0 0 8px', color: '#475569', fontSize: 13 }}>
              A dashboard widget stays mounted, so this is standing access rather than access for one
              conversation.
            </p>
            {request.requestedPermissions.map((permission) => (
              <label key={permission} style={{ display: 'block' }}>
                <input
                  type="checkbox"
                  checked={permissions.has(permission)}
                  onChange={() => toggle(permissions, setPermissions, permission)}
                />{' '}
                {PERMISSION_LABELS[permission] ?? permission}
              </label>
            ))}
            <p style={{ margin: '8px 0 0', color: '#475569', fontSize: 13 }}>
              Camera and microphone will not work regardless: widgets run without a same-origin
              identity, and granting one to make these work would remove the containment that keeps a
              widget from reading your other data.
            </p>
          </section>
        )}

        <footer style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
          <button onClick={onCancel}>Cancel</button>
          <button
            onClick={() =>
              onApprove({
                widgetId: request.widgetId,
                tools: [...tools],
                capabilities: [...capabilities],
                permissions: [...permissions],
                acceptCsp: true,
              })
            }
          >
            Approve
          </button>
        </footer>
      </div>
    </div>
  )
}
