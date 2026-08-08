/**
 * Persistence over `node:sqlite`.
 *
 * `node:sqlite` rather than better-sqlite3: Electron 43 bundles Node 24, where
 * it is available unflagged. That removes a native build, a postinstall
 * rebuild step, and a dependency on fetching Electron headers.
 *
 * The design rule this module enforces: **a server spec cannot leave the store
 * unverified.** `getServer`/`listServers` return rows with an `integrity` field
 * that is either `'ok'` or `'tampered'`, computed at read time. There is no
 * accessor that hands back a raw spec without that judgement attached, so a
 * caller cannot forget to check (F7).
 */
import { DatabaseSync } from 'node:sqlite'
import { randomUUID } from 'node:crypto'
import { MIGRATIONS } from './schema.js'
import {
  computeSpecHmac,
  verifySpecHmac,
  type SecretVault,
  type ServerSpecIdentity,
} from '../security/vault.js'
import type { Transport } from '../../shared/types.js'

export type Integrity = 'ok' | 'tampered'

export interface StoredServer {
  id: string
  name: string
  transport: Transport
  versionPin: string | null
  enabled: boolean
  createdAt: number
  /**
   * Verdict on the row's HMAC, computed on every read.
   *
   * `'tampered'` means the spec does not match what was approved. Callers must
   * refuse to spawn it; SessionManager does.
   */
  integrity: Integrity
}

export interface NewServer {
  name: string
  transport: Transport
  versionPin?: string | null
  id?: string
}

export class Store {
  readonly #db: DatabaseSync
  readonly #vault: SecretVault

  constructor(path: string, vault: SecretVault) {
    this.#db = new DatabaseSync(path)
    this.#vault = vault

    // WAL for concurrent reads; foreign keys are off by default in SQLite and
    // every ON DELETE CASCADE in the schema depends on them being on.
    this.#db.exec('PRAGMA journal_mode = WAL')
    this.#db.exec('PRAGMA foreign_keys = ON')

    this.#migrate()
  }

  #migrate(): void {
    this.#db.exec('CREATE TABLE IF NOT EXISTS _migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at INTEGER NOT NULL)')

    const applied = new Set(
      (this.#db.prepare('SELECT version FROM _migrations').all() as Array<{ version: number }>)
        .map((r) => r.version),
    )

    for (const migration of MIGRATIONS) {
      if (applied.has(migration.version)) continue
      this.#db.exec('BEGIN')
      try {
        this.#db.exec(migration.sql)
        this.#db
          .prepare('INSERT INTO _migrations (version, name, applied_at) VALUES (?, ?, ?)')
          .run(migration.version, migration.name, Date.now())
        this.#db.exec('COMMIT')
      } catch (error) {
        this.#db.exec('ROLLBACK')
        throw error
      }
    }
  }

  close(): void {
    this.#db.close()
  }

  // -------------------------------------------------------------------------
  // Servers
  // -------------------------------------------------------------------------

  addServer(server: NewServer): StoredServer {
    const id = server.id ?? randomUUID()
    const spec = JSON.stringify(server.transport)
    const versionPin = server.versionPin ?? null
    const createdAt = Date.now()

    const identity: ServerSpecIdentity = {
      id,
      transport: server.transport.kind,
      spec,
      versionPin,
    }

    this.#db
      .prepare(
        `INSERT INTO servers (id, name, transport, spec, spec_hmac, version_pin, enabled, created_at)
         VALUES (?, ?, ?, ?, ?, ?, 1, ?)`,
      )
      .run(id, server.name, server.transport.kind, spec, computeSpecHmac(this.#vault, identity), versionPin, createdAt)

    return {
      id,
      name: server.name,
      transport: server.transport,
      versionPin,
      enabled: true,
      createdAt,
      integrity: 'ok',
    }
  }

  /**
   * Re-sign a server row after a legitimate change.
   *
   * Callable only from a path that has re-confirmed the spec with the user —
   * re-signing is exactly the operation an attacker wants, so it is deliberately
   * not part of a generic `updateServer`.
   */
  reapproveServer(id: string, transport: Transport, versionPin: string | null): void {
    const spec = JSON.stringify(transport)
    const hmac = computeSpecHmac(this.#vault, { id, transport: transport.kind, spec, versionPin })
    this.#db
      .prepare('UPDATE servers SET transport = ?, spec = ?, spec_hmac = ?, version_pin = ? WHERE id = ?')
      .run(transport.kind, spec, hmac, versionPin, id)
  }

  getServer(id: string): StoredServer | null {
    const row = this.#db.prepare('SELECT * FROM servers WHERE id = ?').get(id) as
      | Record<string, unknown>
      | undefined
    return row ? this.#hydrateServer(row) : null
  }

  listServers(): StoredServer[] {
    const rows = this.#db.prepare('SELECT * FROM servers ORDER BY created_at').all() as Array<
      Record<string, unknown>
    >
    return rows.map((row) => this.#hydrateServer(row))
  }

  /**
   * Turn a row into a `StoredServer`, verifying its HMAC on the way out.
   *
   * A tampered row is still returned — the user needs to see it in order to
   * understand the alert — but it is labelled, and a malformed `spec` is
   * downgraded to a stub rather than thrown, so one poisoned row cannot make
   * the whole server list unreadable.
   */
  #hydrateServer(row: Record<string, unknown>): StoredServer {
    const id = String(row.id)
    const spec = String(row.spec)
    const transportKind = String(row.transport)
    const versionPin = row.version_pin === null ? null : String(row.version_pin)

    const integrity: Integrity = verifySpecHmac(
      this.#vault,
      { id, transport: transportKind, spec, versionPin },
      String(row.spec_hmac ?? ''),
    )
      ? 'ok'
      : 'tampered'

    let transport: Transport
    try {
      transport = JSON.parse(spec) as Transport
    } catch {
      transport = { kind: 'stdio', command: '', args: [] }
    }

    return {
      id,
      name: String(row.name),
      transport,
      versionPin,
      enabled: Number(row.enabled) === 1,
      createdAt: Number(row.created_at),
      integrity,
    }
  }

  // -------------------------------------------------------------------------
  // Grants
  // -------------------------------------------------------------------------

  grant(widgetId: string, kind: string, value: string): void {
    this.#db
      .prepare('INSERT OR IGNORE INTO grants (widget_id, kind, value, granted_at) VALUES (?, ?, ?, ?)')
      .run(widgetId, kind, value, Date.now())
  }

  revoke(widgetId: string, kind: string, value: string): void {
    this.#db
      .prepare('DELETE FROM grants WHERE widget_id = ? AND kind = ? AND value = ?')
      .run(widgetId, kind, value)
  }

  hasGrant(widgetId: string, kind: string, value: string): boolean {
    const row = this.#db
      .prepare('SELECT 1 AS present FROM grants WHERE widget_id = ? AND kind = ? AND value = ?')
      .get(widgetId, kind, value)
    return row !== undefined
  }

  listGrants(widgetId: string, kind?: string): string[] {
    const rows = kind
      ? (this.#db
          .prepare('SELECT value FROM grants WHERE widget_id = ? AND kind = ?')
          .all(widgetId, kind) as Array<{ value: string }>)
      : (this.#db
          .prepare('SELECT value FROM grants WHERE widget_id = ?')
          .all(widgetId) as Array<{ value: string }>)
    return rows.map((r) => r.value)
  }

  // -------------------------------------------------------------------------
  // Audit (F8, F12)
  // -------------------------------------------------------------------------

  appendAudit(entry: {
    sessionId?: string | null
    widgetId?: string | null
    direction: string
    method: string
    paramsRedacted: string
    outcome: 'ok' | 'denied' | 'error'
  }): void {
    this.#db
      .prepare(
        `INSERT INTO audit (ts, session_id, widget_id, direction, method, params_redacted, outcome)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        Date.now(),
        entry.sessionId ?? null,
        entry.widgetId ?? null,
        entry.direction,
        entry.method,
        entry.paramsRedacted,
        entry.outcome,
      )
  }

  /** Newest first. */
  recentAudit(limit = 200): Array<Record<string, unknown>> {
    return this.#db
      .prepare('SELECT * FROM audit ORDER BY seq DESC LIMIT ?')
      .all(limit) as Array<Record<string, unknown>>
  }

  /** Size-capped ring (F12): drop the oldest rows beyond `keep`. */
  trimAudit(keep: number): number {
    const before = this.#db.prepare('SELECT COUNT(*) AS n FROM audit').get() as { n: number }
    this.#db
      .prepare('DELETE FROM audit WHERE seq NOT IN (SELECT seq FROM audit ORDER BY seq DESC LIMIT ?)')
      .run(keep)
    const after = this.#db.prepare('SELECT COUNT(*) AS n FROM audit').get() as { n: number }
    return before.n - after.n
  }
}
