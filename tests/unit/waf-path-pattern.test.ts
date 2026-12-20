import { describe, expect, it } from 'bun:test'
import { exactPathPattern, isSafePattern } from '../../app/Guardian/waf-enforcement'

describe('exactPathPattern', () => {
  it('matches the sampled path and nothing wider', () => {
    const pattern = exactPathPattern('/api/v1.2/items?id=1+2')
    const rx = new RegExp(pattern)
    expect(rx.test('/api/v1.2/items?id=1+2')).toBe(true)
    expect(rx.test('/api/v1x2/items?id=1+2')).toBe(false)
    expect(rx.test('/api/v1.2/items?id=1+2/more')).toBe(false)
    expect(rx.test('/prefix/api/v1.2/items?id=1+2')).toBe(false)
  })

  it('produces a pattern the exclusion validator accepts', () => {
    expect(isSafePattern(exactPathPattern(`/x');alert(1);('`))).toBe(true)
    expect(isSafePattern(exactPathPattern('/a(b)*c'))).toBe(true)
  })
})
