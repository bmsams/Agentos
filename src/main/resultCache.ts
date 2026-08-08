/**
 * In-memory last-result cache, for cold mount (F5).
 *
 * Deliberately **not** the persistent `result_cache` table. That one needs
 * AES-GCM with a vault key, a TTL, a per-widget no-cache flag and purge-on-
 * revocation (F4), and all of it belongs to P5. Writing an unencrypted stand-in
 * to disk in the meantime would be the exact thing F4 is about, so this cache
 * lives only in the main process and dies with it.
 *
 * What it buys now: a widget that has been invoked once can be re-mounted and
 * render immediately, which is the mechanism the F5 measurement exercises.
 */

export interface CachedResult {
  toolName: string
  arguments: Record<string, unknown>
  result: unknown
  ts: number
}

export class ResultCache {
  readonly #byWidget = new Map<string, CachedResult>()

  /** Record the most recent successful call for a widget. */
  put(widgetId: string, entry: Omit<CachedResult, 'ts'>): void {
    this.#byWidget.set(widgetId, { ...entry, ts: Date.now() })
  }

  get(widgetId: string): CachedResult | undefined {
    return this.#byWidget.get(widgetId)
  }

  /** Drop on revocation or re-consent, so a stale grant cannot be replayed. */
  forget(widgetId: string): void {
    this.#byWidget.delete(widgetId)
  }
}
