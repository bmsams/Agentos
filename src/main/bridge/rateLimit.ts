/**
 * Per-widget token bucket (F10, invariant 4).
 *
 * Bounds how fast one widget can drive the bridge. This is the cheap half of
 * F10; the review's surviving variant — that a hostile stdio child can flood at
 * the transport layer beneath any per-call budget, and that discarding still
 * costs main-process CPU — is answered by the session QUARANTINED state in
 * `SessionManager`, not here.
 *
 * Time is injected rather than read from `Date.now()` so the tests can advance
 * a clock instead of sleeping.
 */

export interface RateLimitOptions {
  /** Bucket size, and therefore the largest burst allowed. */
  capacity?: number
  /** Seconds for a fully drained bucket to refill. */
  refillSeconds?: number
  now?: () => number
}

export class TokenBucket {
  readonly #capacity: number
  readonly #refillPerMs: number
  readonly #now: () => number
  readonly #buckets = new Map<string, { tokens: number; updated: number }>()

  constructor({ capacity = 10, refillSeconds = 10, now = Date.now }: RateLimitOptions = {}) {
    this.#capacity = capacity
    this.#refillPerMs = capacity / (refillSeconds * 1000)
    this.#now = now
  }

  /** Consume one token. Returns false when the caller should be refused. */
  take(key: string): boolean {
    const now = this.#now()
    const bucket = this.#buckets.get(key) ?? { tokens: this.#capacity, updated: now }

    const refilled = Math.min(this.#capacity, bucket.tokens + (now - bucket.updated) * this.#refillPerMs)
    bucket.updated = now

    if (refilled < 1) {
      bucket.tokens = refilled
      this.#buckets.set(key, bucket)
      return false
    }

    bucket.tokens = refilled - 1
    this.#buckets.set(key, bucket)
    return true
  }

  /** Drop a widget's bucket on unmount, so the map does not grow forever. */
  forget(key: string): void {
    this.#buckets.delete(key)
  }
}
