/**
 * Per-widget runtime telemetry.
 *
 * Two things the host needs regardless of any test:
 *
 *   - **Reported size** (F22). The spec has no `sizeHint`; a view reports its
 *     height at runtime via `ui/notifications/size-changed`. The host has to
 *     clamp and rate-limit it, because an unbounded stream of resize
 *     notifications is grid thrash driven by the widget.
 *   - **Whether the view ever spoke.** A mounted widget that has sent nothing
 *     has not completed its handshake, which is what "the widget is stuck"
 *     actually means and what the chrome should say.
 *
 * The F5 measurement reads both, but neither exists for its benefit — that is
 * the point. A measurement that needed a hook in production code would be
 * measuring something the product does not do.
 */

/** Beyond this a widget is asking for more room than a dashboard tile has. */
const MAX_DIMENSION = 4000
const MIN_INTERVAL_MS = 100

export interface WidgetTelemetry {
  /** Frames received from the view. Non-zero means the handshake completed. */
  frames: number
  width: number
  height: number
  lastSizeAt: number
}

export class TelemetryRegistry {
  readonly #byWidget = new Map<string, WidgetTelemetry>()

  #entry(widgetId: string): WidgetTelemetry {
    let entry = this.#byWidget.get(widgetId)
    if (!entry) {
      entry = { frames: 0, width: 0, height: 0, lastSizeAt: 0 }
      this.#byWidget.set(widgetId, entry)
    }
    return entry
  }

  /** Any frame from the view. The first one proves it connected. */
  noteFrame(widgetId: string): void {
    this.#entry(widgetId).frames += 1
  }

  /**
   * Record a reported size, clamped and rate-limited (F22).
   *
   * Values outside the clamp are pulled into range rather than rejected: a
   * widget reporting nonsense should get a sane tile, not no tile.
   */
  noteSize(widgetId: string, width: unknown, height: unknown, now = Date.now()): boolean {
    const entry = this.#entry(widgetId)
    if (now - entry.lastSizeAt < MIN_INTERVAL_MS) return false

    const clamp = (value: unknown): number => {
      const n = typeof value === 'number' && Number.isFinite(value) ? value : 0
      return Math.max(0, Math.min(MAX_DIMENSION, Math.round(n)))
    }

    entry.width = clamp(width)
    entry.height = clamp(height)
    entry.lastSizeAt = now
    return true
  }

  get(widgetId: string): WidgetTelemetry | undefined {
    return this.#byWidget.get(widgetId)
  }

  forget(widgetId: string): void {
    this.#byWidget.delete(widgetId)
  }
}
