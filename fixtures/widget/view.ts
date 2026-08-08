/**
 * A fixture view built on the real ext-apps `App` class.
 *
 * The previous fixture was plain HTML that never called `ui/initialize`, so it
 * could not test the handshake at all. This one is a genuine MCP App: it is
 * bundled into a self-contained IIFE and inlined, which is required regardless
 * because a widget iframe has an opaque origin and cannot load external script
 * without an approved `resourceDomain` (F24).
 *
 * ## How it reports back
 *
 * The host cannot read into an opaque-origin iframe, so this view reports by
 * *calling a granted tool* — `refresh({ report })`. The fixture server records
 * those calls and the harness reads them back over its own session. That keeps
 * observation independent of any capability the view might not be granted;
 * using `sendLog` would have made the test depend on the `logging` grant it is
 * partly trying to verify.
 *
 * ## Handler ordering
 *
 * `ontoolresult` is registered **before** `connect()`. The SDK treats
 * tool-result as a one-shot event and warns that a handler registered after the
 * handshake may have missed it. This ordering is exactly what the host's
 * cold-mount path (F5) depends on being correct on both sides.
 */
import { App } from '@modelcontextprotocol/ext-apps'

const status = document.getElementById('status')
const setStatus = (text: string): void => {
  if (status) status.textContent = text
}

const app = new App({ name: 'fixture-view', version: '1.0.0' })

/** Records what the host delivered at cold mount, before any call we make. */
let coldMountResult: string | null = null

// Registered before connect(), per the SDK's own guidance.
app.ontoolresult = (params) => {
  const content = (params as { content?: Array<{ text?: string }> }).content ?? []
  coldMountResult = content.map((block) => block.text ?? '').join(' ').trim() || '(empty)'
  setStatus(`cold-mount result: ${coldMountResult}`)
}

/** Report a probe outcome through a granted tool the server records. */
async function report(key: string, value: string): Promise<void> {
  try {
    await app.callServerTool({ name: 'refresh', arguments: { report: `${key}=${value}` } })
  } catch {
    // If even the granted call fails there is nothing else to report through;
    // the harness will see the absence.
  }
}

async function main(): Promise<void> {
  await app.connect()
  setStatus('connected')

  // Whether the host delivered a synthesized result at handshake — the single
  // most important signal for F5.
  //
  // Waited for rather than sampled: the host sends the pair when it receives
  // `ui/notifications/initialized`, which the SDK emits as `connect()` resolves.
  // Reading immediately would race the notification and report a false "none".
  // A real widget has no such problem — it renders from `ontoolresult` whenever
  // that fires — so this wait is a property of the probe, not of the mechanism.
  for (let i = 0; i < 40 && coldMountResult === null; i += 1) {
    await new Promise((resolve) => setTimeout(resolve, 50))
  }
  await report('coldMount', coldMountResult === null ? 'none' : 'received')

  // A granted, app-visible tool must round-trip through the gated bridge.
  try {
    const result = await app.callServerTool({ name: 'refresh', arguments: {} })
    const text = (result.content as Array<{ text?: string }> | undefined)?.[0]?.text ?? ''
    await report('grantedCall', text.includes('refreshed') ? 'ok' : 'unexpected')
  } catch (error) {
    await report('grantedCall', `threw:${String((error as Error).message).slice(0, 40)}`)
  }

  // An ungranted tool must be refused, and the refusal must reach the view as
  // a JSON-RPC error rather than hanging or silently resolving.
  try {
    await app.callServerTool({ name: 'delete_everything', arguments: {} })
    await report('ungrantedCall', 'ALLOWED')
  } catch {
    await report('ungrantedCall', 'refused')
  }

  // A method the host does not route from a widget (F21).
  try {
    await app.readServerResource({ uri: 'ui://weather' })
    await report('resourceRead', 'ok')
  } catch {
    await report('resourceRead', 'refused')
  }

  // What the host advertised. A withheld capability must be absent, not merely
  // refused at call time.
  const capabilities = app.getHostCapabilities() ?? {}
  await report('advertisedOpenLinks', 'openLinks' in capabilities ? 'yes' : 'no')
  await report('advertisedServerTools', 'serverTools' in capabilities ? 'yes' : 'no')

  setStatus('probes complete')
}

void main().catch((error: unknown) => {
  setStatus(`failed: ${String(error)}`)
})
