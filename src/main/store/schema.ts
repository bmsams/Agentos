/**
 * Schema and migrations.
 *
 * Two deliberate departures from LLD v1:
 *
 *   - `widget_descriptors` has no `sizeHint` column. The spec has no such field
 *     (F22); size arrives at runtime as `ui/notifications/size-changed`.
 *   - `servers` carries `spec_hmac`. The confirm-on-add sheet in v1 covered the
 *     moment of installation but nothing afterwards, so anything with write
 *     access to this file could install an implant by editing a row (F7).
 *
 * Approvals live in their own table rather than as columns on
 * `widget_descriptors`. Keeping "what the server currently declares" and "what
 * the user agreed to" in separate rows makes it hard to write the bug where a
 * discovery pass overwrites the approval it is supposed to be compared against.
 */

export interface Migration {
  version: number
  name: string
  sql: string
}

export const MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: 'initial',
    sql: `
      CREATE TABLE servers (
        id           TEXT PRIMARY KEY,
        name         TEXT NOT NULL,
        transport    TEXT NOT NULL CHECK(transport IN ('stdio','http')),
        spec         TEXT NOT NULL,
        -- HMAC over (id, transport, spec, version_pin), keyed from the vault.
        -- SessionManager refuses to spawn on a mismatch (F7).
        spec_hmac    TEXT NOT NULL,
        -- Package version or content hash. NULL is legal but flagged in the UI:
        -- an unpinned 'npx pkg@latest' is a standing invitation.
        version_pin  TEXT,
        enabled      INTEGER NOT NULL DEFAULT 1,
        created_at   INTEGER NOT NULL
      );

      -- Content-addressed widget bytes.
      --
      -- This table is append-only and immutable by construction: the key IS the
      -- hash of the value, so "update the bytes at this hash" is not an
      -- expressible operation. That property is what actually enforces F2.
      -- An earlier revision kept the blob in widget_descriptors and updated it
      -- on rediscovery, which meant a republished document kept the approved
      -- hash's URL working while serving the new bytes — the approval check
      -- passed and the user got the swapped payload. Storing content by hash
      -- removes the possibility rather than guarding against it.
      CREATE TABLE widget_html (
        html_hash  TEXT PRIMARY KEY,
        bytes      BLOB NOT NULL,
        first_seen INTEGER NOT NULL
      );

      CREATE TABLE widget_descriptors (
        id            TEXT PRIMARY KEY,
        server_id     TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
        tool_name     TEXT NOT NULL,
        resource_uri  TEXT NOT NULL,
        -- The hash the server currently publishes. Compared against
        -- widget_approvals.approved_html_hash to detect a change; never used
        -- to decide what to serve.
        html_hash     TEXT NOT NULL,
        csp           TEXT NOT NULL DEFAULT '{}',
        permissions   TEXT NOT NULL DEFAULT '{}',
        prefers_border INTEGER NOT NULL DEFAULT 0,
        discovered_at INTEGER NOT NULL,
        revoked       INTEGER NOT NULL DEFAULT 0,
        UNIQUE(server_id, tool_name, resource_uri)
      );

      -- What the user consented to. The pin is the whole row: HTML hash, CSP,
      -- and the schema of every granted tool (F2, F9).
      CREATE TABLE widget_approvals (
        widget_id                  TEXT PRIMARY KEY REFERENCES widget_descriptors(id) ON DELETE CASCADE,
        approved_html_hash         TEXT NOT NULL,
        approved_csp               TEXT NOT NULL,
        approved_tool_schema_hashes TEXT NOT NULL DEFAULT '{}',
        approved_at                INTEGER NOT NULL
      );

      CREATE TABLE dashboards (
        id   TEXT PRIMARY KEY,
        name TEXT NOT NULL
      );

      CREATE TABLE layout (
        dashboard_id TEXT NOT NULL REFERENCES dashboards(id) ON DELETE CASCADE,
        widget_id    TEXT NOT NULL REFERENCES widget_descriptors(id) ON DELETE CASCADE,
        x INTEGER NOT NULL, y INTEGER NOT NULL,
        w INTEGER NOT NULL, h INTEGER NOT NULL,
        refresh TEXT NOT NULL DEFAULT '{"mode":"manual"}',
        PRIMARY KEY (dashboard_id, widget_id)
      );

      CREATE TABLE grants (
        widget_id  TEXT NOT NULL REFERENCES widget_descriptors(id) ON DELETE CASCADE,
        kind       TEXT NOT NULL CHECK(kind IN ('tool','autopoll','domain','intent_link','capability','permission')),
        value      TEXT NOT NULL,
        granted_at INTEGER NOT NULL,
        PRIMARY KEY (widget_id, kind, value)
      );

      CREATE TABLE result_cache (
        widget_id   TEXT NOT NULL REFERENCES widget_descriptors(id) ON DELETE CASCADE,
        tool_name   TEXT NOT NULL,
        -- AES-GCM, key from the vault. Tool results routinely contain whatever
        -- the user's accounts contain (F4).
        payload_enc BLOB NOT NULL,
        iv          BLOB NOT NULL,
        ts          INTEGER NOT NULL,
        ttl_s       INTEGER NOT NULL,
        PRIMARY KEY (widget_id, tool_name)
      );

      CREATE TABLE intent_links (
        from_widget TEXT NOT NULL REFERENCES widget_descriptors(id) ON DELETE CASCADE,
        to_widget   TEXT NOT NULL REFERENCES widget_descriptors(id) ON DELETE CASCADE,
        schema_hash TEXT NOT NULL,
        granted_at  INTEGER NOT NULL,
        expires_at  INTEGER NOT NULL,
        PRIMARY KEY (from_widget, to_widget)
      );

      -- Anything a widget pushes toward model context lands here and stays here
      -- until a person promotes it. Never auto-promoted, never crosses a server
      -- boundary (F18, and F15's constraints made concrete).
      CREATE TABLE quarantined_context (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        widget_id   TEXT NOT NULL REFERENCES widget_descriptors(id) ON DELETE CASCADE,
        server_id   TEXT NOT NULL,
        content     TEXT NOT NULL,
        received_at INTEGER NOT NULL,
        promoted    INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE audit (
        seq             INTEGER PRIMARY KEY AUTOINCREMENT,
        ts              INTEGER NOT NULL,
        session_id      TEXT,
        widget_id       TEXT,
        direction       TEXT NOT NULL,
        method          TEXT NOT NULL,
        -- Param keys and value hashes only. An audit log is not a secret store,
        -- and there is no mode that logs values (F8).
        params_redacted TEXT NOT NULL,
        outcome         TEXT NOT NULL CHECK(outcome IN ('ok','denied','error'))
      );

      CREATE INDEX idx_audit_ts ON audit(ts);
      CREATE INDEX idx_widget_server ON widget_descriptors(server_id);
      CREATE INDEX idx_grants_widget ON grants(widget_id);
    `,
  },
]

export const LATEST_VERSION = MIGRATIONS[MIGRATIONS.length - 1]!.version
