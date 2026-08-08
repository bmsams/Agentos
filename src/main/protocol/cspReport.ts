/**
 * CSP violation report handling.
 *
 * A widget cannot report on its own containment — it has an opaque origin and
 * the host cannot read into it. The browser reports instead, which is what
 * turns F1's regression check ("the fetch must fail") from an assertion about a
 * header string into an observation about a running document.
 *
 * The report body is attacker-influenced: `blocked-uri` is whatever the widget
 * tried to reach, and it ends up in the audit log and later the audit viewer.
 * So it is reduced to a directive and an origin rather than stored verbatim
 * (F8, F12).
 */

export interface CspViolationSummary {
  directive: string
  blockedOrigin: string
}

export function summarizeCspReport(report: unknown): CspViolationSummary {
  // Chromium posts `{"csp-report": {...}}` for report-uri. Accept a bare body
  // too, so a future move to the Reporting API does not silently yield blanks.
  const body =
    ((report as { 'csp-report'?: Record<string, unknown> })?.['csp-report'] ??
      report) as Record<string, unknown> | undefined

  const get = (key: string): string => {
    const value = body?.[key]
    return typeof value === 'string' ? value : ''
  }

  let blockedOrigin = 'unknown'
  const blocked = get('blocked-uri')
  if (blocked) {
    try {
      blockedOrigin = new URL(blocked).origin
    } catch {
      // Keywords such as "inline", "eval" and "" are not URLs.
      blockedOrigin = blocked.slice(0, 32)
    }
  }

  // `effective-directive` is the precise one; `violated-directive` is the
  // legacy spelling and still what some engines send.
  return { directive: get('effective-directive') || get('violated-directive'), blockedOrigin }
}
