/**
 * F16 (Critical) — CSP header injection via server-declared domains.
 *
 * Threat: a malicious server author controls every string in
 * `_meta.ui.csp.*Domains`, and those strings are destined for a response
 * header. If any of them can carry a `\r\n`, a `;`, or a space, the server
 * rewrites the policy it is supposed to be constrained by — which collapses
 * F1 (network policy) and F2 (hash pinning) together, since both reduce to
 * "the header says so".
 *
 * The bar these tests hold the code to is deliberately strict: it is not
 * enough that a hostile declaration is *neutralized*. The emitted header must
 * be byte-identical to the header we would have emitted had the server
 * declared nothing at all.
 */
import { describe, it, expect } from 'vitest'
import { parseCspSource, validateSources } from '../../src/main/security/cspDomain.js'
import { buildCspHeader, validateDeclaredCsp, emptyApprovedSources } from '../../src/main/security/cspBuild.js'

const INJECTION_PAYLOADS: Array<[label: string, payload: string]> = [
  ['CRLF + new header', 'evil.com\r\nX-Injected: pwned'],
  ['bare LF + new header', 'evil.com\nX-Injected: pwned'],
  ['bare CR', 'evil.com\rX-Injected: pwned'],
  ['directive break via semicolon', "evil.com; script-src *"],
  ['directive break via semicolon, no space', 'evil.com;script-src *'],
  ['space-separated extra source', 'evil.com *'],
  ['comma-separated policy split', 'evil.com, default-src *'],
  ['quoted keyword smuggling', "evil.com 'unsafe-eval'"],
  ['wildcard-all', '*'],
  ['scheme source', 'data:'],
  ['javascript scheme', 'javascript:alert(1)'],
  ['null byte', 'evil.com\u0000.good.com'],
  ['tab separator', 'evil.com\tscript-src *'],
  ['form feed', 'evil.com\f*'],
  ['unicode line separator', 'evil.com\u2028*'],
  ['unicode paragraph separator', 'evil.com\u2029*'],
  ['vertical tab', 'evil.com\v*'],
  ['credentials', 'user:pass@evil.com'],
  ['path traversal', 'good.com/../../evil'],
  ['query string', 'good.com?x=1'],
  ['fragment', 'good.com#frag'],
  ['http downgrade', 'http://good.com'],
  ['embedded wildcard', 'ev*il.com'],
  ['double wildcard', '*.*.com'],
  ['IPv4 literal', '169.254.169.254'],
  ['IPv6 literal', '[::1]'],
  ['loopback by name', 'localhost'],
  ['single label', 'intranet'],
]

describe('F16: no server-declared string can reach the CSP header', () => {
  it.each(INJECTION_PAYLOADS)('rejects %s', (_label, payload) => {
    const parsed = parseCspSource(payload)
    expect(parsed.ok).toBe(false)
  })

  it('emits a header byte-identical to the no-declaration case for every payload', () => {
    const baseline = buildCspHeader(emptyApprovedSources())

    for (const [label, payload] of INJECTION_PAYLOADS) {
      const { sources } = validateDeclaredCsp({
        connectDomains: [payload],
        resourceDomains: [payload],
        frameDomains: [payload],
        baseUriDomains: [payload],
      })
      expect(buildCspHeader(sources), `payload: ${label}`).toBe(baseline)
    }
  })

  it('never emits a CR or LF, whatever the declaration', () => {
    const { sources } = validateDeclaredCsp({
      connectDomains: INJECTION_PAYLOADS.map(([, p]) => p),
      resourceDomains: INJECTION_PAYLOADS.map(([, p]) => p),
    })
    const header = buildCspHeader(sources)
    expect(header).not.toMatch(/[\r\n]/)
  })

  it('reports every rejection so consent can show what was refused', () => {
    const result = validateDeclaredCsp({ connectDomains: ['good.com', 'evil.com;script-src *'] })
    expect(result.sources.connect).toEqual(['https://good.com'])
    expect(result.hasRejections).toBe(true)
    expect(result.rejected.connect).toHaveLength(1)
    expect(result.rejected.connect[0]?.raw).toBe('evil.com;script-src *')
  })

  it('keeps one hostile entry from poisoning its well-formed neighbours', () => {
    const { sources } = validateDeclaredCsp({
      connectDomains: ['api.good.com', 'evil.com\r\nX-Injected: 1', 'cdn.good.com'],
    })
    expect(sources.connect).toEqual(['https://api.good.com', 'https://cdn.good.com'])
  })
})

describe('F16: legitimate declarations still work', () => {
  it.each([
    ['bare host normalized to https', 'example.com', 'https://example.com'],
    ['explicit https', 'https://example.com', 'https://example.com'],
    ['websocket', 'wss://stream.example.com', 'wss://stream.example.com'],
    ['leading wildcard', 'https://*.example.com', 'https://*.example.com'],
    ['port preserved', 'https://example.com:8443', 'https://example.com:8443'],
    ['host lowercased', 'HTTPS://Example.COM', 'https://example.com'],
    ['leading zeroes stripped from port', 'https://example.com:00443', 'https://example.com:443'],
  ])('accepts %s', (_label, input, expected) => {
    const parsed = parseCspSource(input)
    expect(parsed).toEqual({ ok: true, value: expected })
  })

  it('deduplicates sources that canonicalize to the same origin', () => {
    const { accepted } = validateSources(['example.com', 'https://example.com', 'EXAMPLE.com'])
    expect(accepted).toEqual(['https://example.com'])
  })

  it('caps the number of sources per directive', () => {
    const many = Array.from({ length: 100 }, (_, i) => `host${i}.example.com`)
    const { accepted, rejected } = validateSources(many)
    expect(accepted.length).toBe(32)
    expect(rejected.length).toBe(68)
  })
})
