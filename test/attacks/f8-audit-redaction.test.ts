/**
 * F8 — the audit log must not become a secret store.
 *
 * LLD v1 offered a per-tool "log values" option. The finding is that tool
 * params routinely carry whatever the user's accounts carry, so any mode that
 * logs values turns the audit trail into the most attractive file on disk. v1.1
 * removed the option; these tests assert there is no path back to it.
 *
 * The bar: for any input, no substring of a secret appears in the output.
 */
import { describe, it, expect } from 'vitest'
import { redactParams } from '../../src/main/audit/redact.js'
import { TokenBucket } from '../../src/main/bridge/rateLimit.js'

const SECRET = 'sk-live-4f9a2c8e1b7d3a6f'

describe('F8: values never survive redaction', () => {
  it('keeps keys and drops values', () => {
    const out = redactParams({ apiKey: SECRET, city: 'Evansville' })
    expect(out).toContain('apiKey')
    expect(out).toContain('city')
    expect(out).not.toContain(SECRET)
    expect(out).not.toContain('Evansville')
  })

  it('reaches secrets nested several levels down', () => {
    const out = redactParams({ auth: { headers: { authorization: `Bearer ${SECRET}` } } })
    expect(out).not.toContain(SECRET)
    expect(out).toContain('authorization')
  })

  it('does not leak values hidden inside arrays', () => {
    const out = redactParams({ tokens: [SECRET, SECRET] })
    expect(out).not.toContain(SECRET)
  })

  it('does not leak values below the depth limit — it stops describing instead', () => {
    // The risk with a depth cap is falling back to JSON.stringify of the
    // remainder. It must degrade to a type tag, never to content.
    const deep = { a: { b: { c: { d: { e: { secret: SECRET } } } } } }
    expect(redactParams(deep, 2)).not.toContain(SECRET)
  })

  it('does not leak binary payloads', () => {
    const out = redactParams({ blob: new TextEncoder().encode(SECRET) })
    expect(out).not.toContain(SECRET)
    expect(out).toContain('bytes')
  })

  it('records string length and a digest, so calls stay comparable', () => {
    const a = redactParams({ q: 'same' })
    const b = redactParams({ q: 'same' })
    const c = redactParams({ q: 'different' })
    expect(a).toBe(b)
    expect(a).not.toBe(c)
  })

  it('does not make a low-entropy value guessable by digesting it unsalted', () => {
    // A bare sha256 of a postcode is reversible by dictionary. The digest is
    // salted per process, so a known plaintext does not yield a known digest.
    const { createHash } = require('node:crypto') as typeof import('node:crypto')
    const naive = createHash('sha256').update('47630').digest('hex').slice(0, 12)
    expect(redactParams({ postcode: '47630' })).not.toContain(naive)
  })

  it('still audits input that cannot be serialized', () => {
    // A widget must not be able to skip the audit log by sending a cycle.
    const cyclic: Record<string, unknown> = {}
    cyclic.self = cyclic
    expect(() => redactParams(cyclic)).not.toThrow()
  })

  it.each([
    ['null', null],
    ['undefined', undefined],
    ['a bare string', SECRET],
    ['a number', 42],
    ['an empty object', {}],
  ])('handles %s without throwing or leaking', (_label, input) => {
    const out = redactParams(input)
    expect(out).not.toContain(SECRET)
    expect(typeof out).toBe('string')
  })
})

describe('F10: the per-widget token bucket bounds call rate', () => {
  it('allows a burst up to capacity, then refuses', () => {
    const bucket = new TokenBucket({ capacity: 3, refillSeconds: 10, now: () => 0 })
    expect(bucket.take('w1')).toBe(true)
    expect(bucket.take('w1')).toBe(true)
    expect(bucket.take('w1')).toBe(true)
    expect(bucket.take('w1')).toBe(false)
  })

  it('refills over time', () => {
    let clock = 0
    const bucket = new TokenBucket({ capacity: 2, refillSeconds: 10, now: () => clock })
    bucket.take('w1')
    bucket.take('w1')
    expect(bucket.take('w1')).toBe(false)

    clock += 5000 // half the refill window → one token back
    expect(bucket.take('w1')).toBe(true)
    expect(bucket.take('w1')).toBe(false)
  })

  it('meters each widget separately, so one flooder cannot starve the rest', () => {
    const bucket = new TokenBucket({ capacity: 1, refillSeconds: 10, now: () => 0 })
    expect(bucket.take('noisy')).toBe(true)
    expect(bucket.take('noisy')).toBe(false)
    expect(bucket.take('quiet')).toBe(true)
  })

  it('never lets a bucket exceed capacity, however long it idles', () => {
    let clock = 0
    const bucket = new TokenBucket({ capacity: 2, refillSeconds: 10, now: () => clock })
    clock += 10_000_000
    expect(bucket.take('w1')).toBe(true)
    expect(bucket.take('w1')).toBe(true)
    expect(bucket.take('w1')).toBe(false)
  })
})
