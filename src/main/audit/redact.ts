/**
 * Audit redaction (F8).
 *
 * LLD v1 had a per-tool redaction rule with a "log values" option. v1.1 removed
 * the option entirely, and this module is why that is enforceable rather than a
 * convention: there is no parameter, no flag, and no overload that causes a
 * value to be written. An audit log is not a secret store, and a log that
 * *can* contain secrets eventually does.
 *
 * What survives redaction is the shape of a call — which keys were present,
 * what types they had, and a short digest that lets two calls be compared for
 * equality without either being readable. That is enough to answer "what did
 * this widget do", which is what the log is for.
 */
import { createHash } from 'node:crypto'

/** Short, salted-per-process digest. Long enough to compare, too short to attack. */
const DIGEST_CHARS = 12

/**
 * Per-process salt.
 *
 * Without it, a digest of a low-entropy value (a postcode, an account number)
 * is trivially reversible by a dictionary. With it, digests stay comparable
 * within one run of the app and reveal nothing across runs — which matches how
 * the log is actually read.
 */
const SALT = createHash('sha256').update(String(process.pid)).update(String(Math.random())).digest()

function digest(value: string): string {
  return createHash('sha256').update(SALT).update(value, 'utf8').digest('hex').slice(0, DIGEST_CHARS)
}

function describe(value: unknown, depth: number): unknown {
  if (value === null) return 'null'
  if (value === undefined) return 'undefined'

  switch (typeof value) {
    case 'boolean':
      // Booleans carry at most one bit and are usually flags worth seeing.
      return value
    case 'number':
      return 'number'
    case 'string':
      return `string(${value.length}):${digest(value)}`
    case 'function':
      return 'function'
    case 'object':
      break
    default:
      return typeof value
  }

  if (Array.isArray(value)) {
    if (depth <= 0) return `array(${value.length})`
    return { array: value.length, items: value.slice(0, 8).map((item) => describe(item, depth - 1)) }
  }

  if (value instanceof Uint8Array) return `bytes(${value.byteLength})`

  if (depth <= 0) return 'object'
  const out: Record<string, unknown> = {}
  for (const [key, nested] of Object.entries(value as Record<string, unknown>)) {
    out[key] = describe(nested, depth - 1)
  }
  return out
}

/**
 * Redact a params object for the audit log.
 *
 * Keys are preserved because they are the useful part; every value becomes a
 * type tag plus a digest.
 */
export function redactParams(params: unknown, maxDepth = 4): string {
  try {
    return JSON.stringify(describe(params, maxDepth))
  } catch {
    // Cyclic or otherwise unserializable input must not be able to stop a call
    // from being audited.
    return '"unserializable"'
  }
}
