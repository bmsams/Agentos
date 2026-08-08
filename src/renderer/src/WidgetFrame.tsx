/**
 * One mounted widget.
 *
 * The sandbox attribute is the load-bearing line in this file. `allow-scripts`
 * and nothing else:
 *
 *   - No `allow-same-origin`, ever. Granting it would give the document a real
 *     origin and hand it back the storage and same-origin reach that the whole
 *     containment story removes. It is also why CSP `'self'` is inert for
 *     widgets and inline script is load-bearing (F24) — a cost we accept.
 *   - No `allow-popups`, `allow-top-navigation`, or `allow-forms`. The CSP
 *     header blocks form submission too (F17); this is the second lock.
 *
 * `src` is `app://widget/{approvedHash}` — the *approved* hash, so the bytes
 * served are the bytes consented to and a post-consent swap has no URL (F2).
 */
import { useEffect, useRef } from 'react'
import { buildAllowAttribute } from '@modelcontextprotocol/ext-apps/app-bridge'
import { attachBridge, type MountedBridge } from './widgetBridge.js'

export interface WidgetFrameProps {
  /** Opaque, main-minted. The renderer cannot construct or inspect it. */
  mountToken: string
  approvedHtmlHash: string
  /** Host capabilities for this widget, derived in main from its grants. */
  capabilities: Record<string, unknown>
  /** Only the permissions the user granted (F23). */
  permissions?: { camera?: object; microphone?: object; geolocation?: object; clipboardWrite?: object }
  title: string
  onError?: (error: unknown) => void
}

export function WidgetFrame({
  mountToken,
  approvedHtmlHash,
  capabilities,
  permissions,
  title,
  onError,
}: WidgetFrameProps): React.JSX.Element {
  const ref = useRef<HTMLIFrameElement>(null)
  const mounted = useRef<MountedBridge | null>(null)

  useEffect(() => {
    const iframe = ref.current
    if (!iframe) return

    let cancelled = false

    const onLoad = (): void => {
      attachBridge(iframe, mountToken, capabilities)
        .then((bridge) => {
          if (cancelled) return void bridge.close()
          mounted.current = bridge
        })
        .catch((error: unknown) => onError?.(error))
    }

    iframe.addEventListener('load', onLoad)
    return () => {
      cancelled = true
      iframe.removeEventListener('load', onLoad)
      void mounted.current?.close()
      mounted.current = null
    }
  }, [mountToken, approvedHtmlHash, capabilities, onError])

  return (
    <iframe
      ref={ref}
      title={title}
      src={`app://widget/${approvedHtmlHash}`}
      // Never add allow-same-origin. See the module comment.
      sandbox="allow-scripts"
      // Empty string when nothing is granted, which denies every feature.
      allow={buildAllowAttribute(permissions)}
      referrerPolicy="no-referrer"
      style={{ width: '100%', height: '100%', border: 'none' }}
    />
  )
}
