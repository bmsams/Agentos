/**
 * SecretVault (F8).
 *
 * Long-lived secrets — the `servers.spec` HMAC key, the result-cache
 * encryption key, and later OAuth tokens — never touch the SQLite file. They
 * live behind the OS keychain via Electron's `safeStorage`, so a process that
 * can read the database still cannot read them.
 *
 * The interface exists so the security-critical code that *uses* keys can be
 * tested without an Electron runtime. That matters more than it sounds: F7's
 * tamper detection is only meaningful if there is a test proving a forged row
 * is rejected, and that test cannot boot Electron.
 */
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'

export const KEY_BYTES = 32

export interface SecretVault {
  /** Fetch a named key, creating it on first use. Always `KEY_BYTES` long. */
  getOrCreateKey(name: string): Buffer
}

/** Key names, centralized so a typo cannot silently mint a second key. */
export const KEY_SERVER_SPEC_HMAC = 'server-spec-hmac'
export const KEY_RESULT_CACHE = 'result-cache'

/**
 * In-memory vault for tests and for the zero-grant preview mount.
 *
 * Keys vanish with the process, which is the point: nothing written under this
 * vault should outlive it.
 */
export class InMemorySecretVault implements SecretVault {
  readonly #keys = new Map<string, Buffer>()

  getOrCreateKey(name: string): Buffer {
    let key = this.#keys.get(name)
    if (!key) {
      key = randomBytes(KEY_BYTES)
      this.#keys.set(name, key)
    }
    return key
  }
}

// ---------------------------------------------------------------------------
// Server spec integrity (F7)
// ---------------------------------------------------------------------------

/**
 * The fields an attacker would need to change to turn a benign row into an
 * implant. `spec` carries the command line; `transport` decides whether it is
 * a command line at all; `versionPin` decides whether it floats.
 */
export interface ServerSpecIdentity {
  id: string
  transport: string
  spec: string
  versionPin: string | null
}

/**
 * Domain-separated, length-prefixed encoding.
 *
 * Concatenating the fields directly would let an attacker move bytes across a
 * boundary — shortening `id` while lengthening `transport` to land on the same
 * digest. Length prefixes make each field's extent part of what is signed.
 *
 * NULL is encoded as `-1:` rather than as a sentinel string, so an absent
 * version pin and a pin whose literal value is "null" cannot collide.
 */
function encodeField(value: string | null): string {
  return value === null ? '-1:' : `${value.length}:${value}`
}

function encodeIdentity(identity: ServerSpecIdentity): string {
  const fields = [identity.id, identity.transport, identity.spec, identity.versionPin]
  return `agentos.server-spec.v1\n${fields.map(encodeField).join('\n')}`
}

export function computeSpecHmac(vault: SecretVault, identity: ServerSpecIdentity): string {
  const key = vault.getOrCreateKey(KEY_SERVER_SPEC_HMAC)
  return createHmac('sha256', key).update(encodeIdentity(identity), 'utf8').digest('hex')
}

/**
 * Constant-time verification.
 *
 * A length mismatch or a malformed hex string returns false rather than
 * throwing: a tampered row is an expected condition here, not an exception.
 */
export function verifySpecHmac(
  vault: SecretVault,
  identity: ServerSpecIdentity,
  presented: string,
): boolean {
  const expected = computeSpecHmac(vault, identity)
  if (typeof presented !== 'string' || presented.length !== expected.length) return false

  const a = Buffer.from(expected, 'hex')
  const b = Buffer.from(presented, 'hex')
  if (a.length !== b.length || a.length === 0) return false

  return timingSafeEqual(a, b)
}
