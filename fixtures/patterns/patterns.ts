/**
 * Init patterns a real MCP App might use.
 *
 * F5 asks whether views written for a chat host survive being cold-mounted by a
 * dashboard. The answer depends almost entirely on *when* a view registers its
 * `ontoolresult` handler, because the SDK treats tool-result as a one-shot
 * event. These four cover the shapes seen in the wild and in the SDK's own
 * examples.
 *
 * They are a controlled corpus, not a substitute for published servers. What
 * they can tell us is which patterns cold mount supports and which it cannot —
 * which is the actionable half, since it says what guidance a widget author
 * would need.
 */
import { App } from '@modelcontextprotocol/ext-apps'

export type PatternName =
  | 'handler-before-connect'
  | 'handler-after-connect'
  | 'render-on-connect'
  | 'never-reads-result'

/** Declared on window by the generated bundle. */
declare const __PATTERN__: PatternName

const status = document.getElementById('status')
const setStatus = (text: string): void => {
  if (status) status.textContent = text
}

/**
 * Report by resizing.
 *
 * The host cannot read into an opaque-origin iframe, and these fixtures must not
 * depend on a granted tool, so the signal is the one the SDK sends anyway:
 * `ui/notifications/size-changed`. A view that rendered content is taller than
 * one that did not, and the host classifies on that.
 */
function render(text: string): void {
  setStatus(text)
  const filler = document.createElement('div')
  filler.style.height = '400px'
  filler.textContent = text
  document.body.appendChild(filler)
}

async function main(): Promise<void> {
  const app = new App({ name: `pattern-${__PATTERN__}`, version: '1.0.0' })

  if (__PATTERN__ === 'handler-before-connect') {
    // The SDK's documented shape, and the only one guaranteed to see a
    // notification the host sends immediately after `initialized`.
    app.ontoolresult = (params) => {
      const content = (params as { content?: Array<{ text?: string }> }).content ?? []
      render(`rendered: ${content.map((b) => b.text ?? '').join(' ')}`)
    }
    await app.connect()
  } else if (__PATTERN__ === 'handler-after-connect') {
    // The mistake the SDK warns about. Whether this works depends on the host
    // sending the result *after* `initialized` rather than eagerly, and on the
    // handler being attached within the same task.
    await app.connect()
    app.ontoolresult = (params) => {
      const content = (params as { content?: Array<{ text?: string }> }).content ?? []
      render(`rendered late: ${content.map((b) => b.text ?? '').join(' ')}`)
    }
  } else if (__PATTERN__ === 'render-on-connect') {
    // A view that draws from its own state and never waits for a result. Cold
    // mount is irrelevant to it — it should always render.
    await app.connect()
    render('rendered without any tool result')
  } else {
    // Connects, then does nothing. The negative control: cold mount must not be
    // credited for a view that was never going to show anything.
    await app.connect()
    setStatus('connected, rendering nothing')
  }
}

void main().catch((error: unknown) => {
  setStatus(`failed: ${String(error)}`)
})
