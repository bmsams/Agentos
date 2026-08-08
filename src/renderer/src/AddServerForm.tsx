/**
 * Adding a server.
 *
 * The missing piece that made this a library rather than an app: every path to
 * a working dashboard starts here, and until now nothing in the UI called
 * `servers:add` at all.
 *
 * A stdio spec is a command line the host spawns on every start, forever, so
 * this form is a security surface rather than a settings pane. Two things
 * follow:
 *
 *   - The command is entered as separate fields rather than one shell string.
 *     Nothing here is passed to a shell, and splitting the display makes what
 *     will execute legible rather than hidden inside quoting.
 *   - Submitting does not add anything. Main shows the resolved command in a
 *     host dialog first (F7), because after the row is written the HMAC only
 *     detects *later* tampering — not a command the user waved through.
 */
import { useState } from 'react'
import { host } from './hostApi.js'

export interface AddServerFormProps {
  onAdded: () => void
  /** Set when there is no keychain: adding would store an unsignable spec. */
  disabledReason: string | null
}

export function AddServerForm({ onAdded, disabledReason }: AddServerFormProps): React.JSX.Element {
  const [kind, setKind] = useState<'stdio' | 'http'>('stdio')
  const [name, setName] = useState('')
  const [command, setCommand] = useState('')
  const [args, setArgs] = useState('')
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)

  const submit = async (): Promise<void> => {
    setBusy(true)
    setError(null)
    try {
      const transport =
        kind === 'stdio'
          ? // Split on whitespace, not through a shell. A server author who
            // needs shell semantics has to say so explicitly by invoking one.
            { kind: 'stdio' as const, command: command.trim(), args: args.trim().split(/\s+/).filter(Boolean) }
          : { kind: 'http' as const, url: url.trim() }

      const result = await host().servers.add({ name: name.trim(), transport })
      if (!result.ok) {
        setError(result.reason ?? 'could not add that server')
        return
      }
      setName('')
      setCommand('')
      setArgs('')
      setUrl('')
      onAdded()
    } finally {
      setBusy(false)
    }
  }

  if (disabledReason) {
    return (
      <p style={{ color: '#475569' }}>
        Adding a server is unavailable: {disabledReason}
      </p>
    )
  }

  return (
    <form
      onSubmit={(event) => {
        event.preventDefault()
        void submit()
      }}
      style={{ display: 'grid', gap: 8, maxWidth: 560 }}
    >
      <div style={{ display: 'flex', gap: 12 }}>
        <label>
          <input type="radio" checked={kind === 'stdio'} onChange={() => setKind('stdio')} /> Local
          program
        </label>
        <label>
          <input type="radio" checked={kind === 'http'} onChange={() => setKind('http')} /> Remote
          URL
        </label>
      </div>

      <label>
        Name
        <br />
        <input
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="Weather"
          style={{ width: '100%' }}
        />
      </label>

      {kind === 'stdio' ? (
        <>
          <label>
            Command
            <br />
            <input
              value={command}
              onChange={(e) => setCommand(e.target.value)}
              placeholder="npx"
              style={{ width: '100%' }}
            />
          </label>
          <label>
            Arguments
            <br />
            <input
              value={args}
              onChange={(e) => setArgs(e.target.value)}
              placeholder="-y some-mcp-server@1.2.3"
              style={{ width: '100%' }}
            />
          </label>
          <p style={{ margin: 0, color: '#475569', fontSize: 13 }}>
            This program runs on your computer every time the app starts. Pin a version rather than
            using <code>@latest</code>, so it cannot change under you.
          </p>
        </>
      ) : (
        <label>
          URL
          <br />
          <input
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com/mcp"
            style={{ width: '100%' }}
          />
        </label>
      )}

      {error && (
        <div role="alert" style={{ color: '#b91c1c' }}>
          {error}
        </div>
      )}

      <div>
        <button type="submit" disabled={busy}>
          {busy ? 'Adding…' : 'Add server'}
        </button>
      </div>
    </form>
  )
}
