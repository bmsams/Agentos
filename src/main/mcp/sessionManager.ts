/**
 * MCP session lifecycle.
 *
 * The security-relevant part of this file is small and sits at the top of
 * `connect`: a server whose stored spec fails its HMAC is never spawned (F7).
 * Everything below that is ordinary connection management.
 *
 * Note what the integrity gate protects against and what it does not. It stops
 * an implant installed by editing the database. It does not stop a user who
 * confirms an alarming command at the consent sheet — that is their call, and
 * the row is then honestly signed.
 */
import { Client } from '@modelcontextprotocol/sdk/client/index.js'
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js'
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js'
import type { Transport as McpTransport } from '@modelcontextprotocol/sdk/shared/transport.js'
import type { SessionState } from '../../shared/types.js'
import type { Store, StoredServer } from '../store/db.js'

/** The MCP Apps extension identifier and the MIME type it negotiates over. */
export const UI_EXTENSION = 'io.modelcontextprotocol/ui'
export const UI_MIME_TYPE = 'text/html;profile=mcp-app'

const HOST_INFO = { name: 'agentos-dashboard', version: '0.1.0' } as const

export class SpecTamperedError extends Error {
  constructor(readonly serverId: string) {
    super(
      `Refusing to start server ${serverId}: its stored command does not match what was approved. ` +
        `Someone or something changed it outside the app (F7).`,
    )
    this.name = 'SpecTamperedError'
  }
}

export interface Session {
  serverId: string
  client: Client
  state: SessionState
  /** Whether the server acknowledged the UI extension during initialize. */
  supportsUi: boolean
}

export interface SessionEvents {
  onStateChange?: (serverId: string, state: SessionState) => void
  /** Raised for a tampered spec, so the UI can show an alert rather than a stack trace. */
  onTamperAlert?: (server: StoredServer) => void
}

export class SessionManager {
  readonly #sessions = new Map<string, Session>()
  readonly #store: Store
  readonly #events: SessionEvents

  constructor(store: Store, events: SessionEvents = {}) {
    this.#store = store
    this.#events = events
  }

  get(serverId: string): Session | undefined {
    return this.#sessions.get(serverId)
  }

  list(): Session[] {
    return [...this.#sessions.values()]
  }

  /**
   * Connect to a server.
   *
   * Reads the spec through the store, which attaches an integrity verdict, and
   * refuses anything not marked `'ok'`. There is deliberately no overload that
   * takes a `Transport` directly — that would be a way to spawn a command
   * without passing the gate.
   */
  async connect(serverId: string): Promise<Session> {
    const existing = this.#sessions.get(serverId)
    if (existing && existing.state === 'ready') return existing

    const server = this.#store.getServer(serverId)
    if (!server) throw new Error(`No such server: ${serverId}`)

    if (server.integrity !== 'ok') {
      this.#setState(serverId, 'tampered')
      this.#events.onTamperAlert?.(server)
      this.#store.appendAudit({
        sessionId: serverId,
        direction: 'host',
        method: 'session/connect',
        paramsRedacted: JSON.stringify({ serverId, reason: 'spec-hmac-mismatch' }),
        outcome: 'denied',
      })
      throw new SpecTamperedError(serverId)
    }

    this.#setState(serverId, 'connecting')

    const client = new Client(HOST_INFO, {
      capabilities: {
        // Advertise MCP Apps support. Servers check this before registering
        // UI-enabled tools, so omitting it means we see no widgets at all.
        extensions: { [UI_EXTENSION]: { mimeTypes: [UI_MIME_TYPE] } },
      },
    })

    const transport = this.#createTransport(server)

    try {
      await client.connect(transport)
    } catch (error) {
      this.#setState(serverId, 'backoff')
      throw error
    }

    const session: Session = {
      serverId,
      client,
      state: 'ready',
      supportsUi: this.#negotiatedUi(client),
    }
    this.#sessions.set(serverId, session)
    this.#setState(serverId, 'ready')

    this.#store.appendAudit({
      sessionId: serverId,
      direction: 'host->server',
      method: 'initialize',
      paramsRedacted: JSON.stringify({ supportsUi: session.supportsUi }),
      outcome: 'ok',
    })

    return session
  }

  #createTransport(server: StoredServer): McpTransport {
    if (server.transport.kind === 'stdio') {
      return new StdioClientTransport({
        command: server.transport.command,
        args: server.transport.args,
        // Inherit nothing by default: the child gets what it was configured
        // with, not the host's whole environment.
        env: server.transport.env ?? {},
      })
    }
    return new StreamableHTTPClientTransport(new URL(server.transport.url))
  }

  /**
   * Did the server echo the UI extension back in its capabilities?
   *
   * **Informational only — never gate on this.** In MCP Apps the extension is
   * advertised client→server: the client declares `mimeTypes` in `initialize`,
   * and the server checks it with `getUiCapability`. Nothing requires the server
   * to echo it, and the SDK's own `McpServer` does not. A conforming
   * widget-bearing server therefore reports `false` here.
   *
   * The only sound way to learn whether a server has widgets is discovery —
   * does any tool declare a `ui://` resource. See F26.
   */
  #negotiatedUi(client: Client): boolean {
    const capabilities = client.getServerCapabilities() as
      | { extensions?: Record<string, unknown> }
      | undefined
    return capabilities?.extensions?.[UI_EXTENSION] !== undefined
  }

  #setState(serverId: string, state: SessionState): void {
    const session = this.#sessions.get(serverId)
    if (session) session.state = state
    this.#events.onStateChange?.(serverId, state)
  }

  /**
   * Sustained transport-level overflow (F10).
   *
   * The review's variant on F10 was that budget accounting still costs CPU to
   * discard, and a hostile stdio child can flood at the transport layer beneath
   * any per-notification budget. Quarantine is the circuit breaker: stop
   * reading, surface it, and require a person to resume.
   */
  async quarantine(serverId: string, reason: string): Promise<void> {
    const session = this.#sessions.get(serverId)
    if (!session) return

    this.#store.appendAudit({
      sessionId: serverId,
      direction: 'host',
      method: 'session/quarantine',
      paramsRedacted: JSON.stringify({ reason }),
      outcome: 'denied',
    })

    await session.client.close().catch(() => undefined)
    this.#setState(serverId, 'quarantined')
  }

  async disconnect(serverId: string): Promise<void> {
    const session = this.#sessions.get(serverId)
    if (!session) return
    await session.client.close().catch(() => undefined)
    this.#sessions.delete(serverId)
    this.#events.onStateChange?.(serverId, 'disconnected')
  }

  async closeAll(): Promise<void> {
    await Promise.all([...this.#sessions.keys()].map((id) => this.disconnect(id)))
  }
}
