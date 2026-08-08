/**
 * F17 (High) — directives that do not fall back to `default-src`.
 *
 * `form-action`, `base-uri` and `object-src` are not covered by `default-src`.
 * The MCP Apps spec's own restrictive default omits all three, so a host that
 * implements the spec's default verbatim leaves a widget able to exfiltrate by
 * auto-submitting a form — despite `default-src 'none'; connect-src 'none'`.
 *
 * These tests pin the host template as a strict superset of the spec's.
 */
import { describe, it, expect } from 'vitest'
import {
  buildCspHeader,
  validateDeclaredCsp,
  emptyApprovedSources,
} from '../../src/main/security/cspBuild.js'

function directives(header: string): Map<string, string> {
  const map = new Map<string, string>()
  for (const part of header.split(';')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const idx = trimmed.indexOf(' ')
    if (idx === -1) map.set(trimmed, '')
    else map.set(trimmed.slice(0, idx), trimmed.slice(idx + 1))
  }
  return map
}

describe('F17: the gaps default-src does not cover are closed explicitly', () => {
  const header = buildCspHeader(emptyApprovedSources())
  const d = directives(header)

  it("blocks form submission with form-action 'none'", () => {
    expect(d.get('form-action')).toBe("'none'")
  })

  it("pins base-uri when the server declares no baseUriDomains", () => {
    expect(d.get('base-uri')).toBe("'none'")
  })

  it("states object-src explicitly", () => {
    expect(d.get('object-src')).toBe("'none'")
  })

  it('blocks workers', () => {
    expect(d.get('worker-src')).toBe("'none'")
  })

  it('starts from a deny-all default', () => {
    expect(d.get('default-src')).toBe("'none'")
  })

  it("leaves connect-src at 'none' when nothing is approved", () => {
    expect(d.get('connect-src')).toBe("'none'")
  })

  it('carries a sandbox directive, so a wrong iframe attribute is not the only control', () => {
    // Omitting allow-forms here blocks form submission a second way,
    // independently of form-action above.
    expect(d.get('sandbox')).toBe('allow-scripts')
    expect(d.get('sandbox')).not.toContain('allow-same-origin')
    expect(d.get('sandbox')).not.toContain('allow-forms')
    expect(d.get('sandbox')).not.toContain('allow-popups')
    expect(d.get('sandbox')).not.toContain('allow-top-navigation')
  })

  it('does not set frame-ancestors, because the widget must be framable', () => {
    // Widget-in-widget nesting is prevented by frame-src never containing
    // the app: scheme, not by frame-ancestors.
    expect(d.has('frame-ancestors')).toBe(false)
    expect(d.get('frame-src')).toBe("'none'")
  })
})

describe('F17: approved domains widen only the directive they belong to', () => {
  it('a connect grant does not become a script grant', () => {
    const { sources } = validateDeclaredCsp({ connectDomains: ['api.example.com'] })
    const d = directives(buildCspHeader(sources))

    expect(d.get('connect-src')).toBe('https://api.example.com')
    expect(d.get('script-src')).not.toContain('api.example.com')
    expect(d.get('form-action')).toBe("'none'")
  })

  it('a resource grant does not become a connect grant', () => {
    const { sources } = validateDeclaredCsp({ resourceDomains: ['cdn.example.com'] })
    const d = directives(buildCspHeader(sources))

    expect(d.get('script-src')).toContain('https://cdn.example.com')
    expect(d.get('connect-src')).toBe("'none'")
  })

  it('an approved baseUriDomain replaces none, and nothing else moves', () => {
    const { sources } = validateDeclaredCsp({ baseUriDomains: ['example.com'] })
    const d = directives(buildCspHeader(sources))

    expect(d.get('base-uri')).toBe('https://example.com')
    expect(d.get('form-action')).toBe("'none'")
  })

  it('keeps form-action closed even when every domain list is populated', () => {
    const { sources } = validateDeclaredCsp({
      connectDomains: ['a.example.com'],
      resourceDomains: ['b.example.com'],
      frameDomains: ['c.example.com'],
      baseUriDomains: ['d.example.com'],
    })
    expect(directives(buildCspHeader(sources)).get('form-action')).toBe("'none'")
  })
})

describe('F17: report-uri is wired so violations are observable', () => {
  it('appends the report endpoint when configured', () => {
    const header = buildCspHeader(emptyApprovedSources(), { reportUri: 'app://csp-report' })
    expect(directives(header).get('report-uri')).toBe('app://csp-report')
  })

  it('omits it entirely when not configured', () => {
    expect(directives(buildCspHeader(emptyApprovedSources())).has('report-uri')).toBe(false)
  })
})
