import { describe, expect, it } from 'bun:test'
import { parseTimestampInput, parseUtcMs, utcIso } from '../src/index'

describe('reading timestamps as UTC', () => {
  it('reads a stored value with no zone as UTC, and one with a zone as written', () => {
    const instant = Date.UTC(2026, 11, 6, 14, 14, 36, 957)
    expect(parseUtcMs('2026-12-06T14:14:36.957')).toBe(instant)
    expect(parseUtcMs('2026-12-06 14:14:36.957')).toBe(instant)
    expect(parseUtcMs('2026-12-06T14:14:36.957Z')).toBe(instant)
    expect(parseUtcMs('2026-12-06T16:14:36.957+02:00')).toBe(instant)
    expect(parseUtcMs('')).toBeNaN()
    expect(parseUtcMs(null)).toBeNaN()
  })

  it('takes a Date, as Postgres returns a timestamp column, as the instant it is', () => {
    const instant = Date.UTC(2026, 11, 6, 14, 14, 36, 957)
    expect(parseUtcMs(new Date(instant))).toBe(instant)
    expect(parseUtcMs(new Date(Number.NaN))).toBeNaN()
  })

  it('writes a stored timestamp from either database as one UTC instant', () => {
    const written = '2026-12-06T14:14:36.957Z'
    expect(utcIso('2026-12-06 14:14:36.957')).toBe(written)
    expect(utcIso('2026-12-06T14:14:36.957')).toBe(written)
    expect(utcIso(new Date(written))).toBe(written)
    expect(utcIso('2026-12-06T16:14:36.957+02:00')).toBe(written)
    expect(utcIso(null)).toBeNull()
    expect(utcIso(undefined)).toBeNull()
    expect(utcIso('')).toBeNull()
    expect(utcIso('not a time')).toBe('not a time')
    expect(utcIso(42)).toBeNull()
  })

  it('takes ISO 8601 input only, a date alone as midnight UTC', () => {
    expect(parseTimestampInput('2099-12-31')).toBe(Date.UTC(2099, 11, 31))
    expect(parseTimestampInput('2099-12-31T10:00')).toBe(Date.UTC(2099, 11, 31, 10))
    expect(parseTimestampInput('2099-12-31 10:00:00')).toBe(Date.UTC(2099, 11, 31, 10))
    expect(parseTimestampInput('2099-12-31T10:00:00-0500')).toBe(Date.UTC(2099, 11, 31, 15))
    for (const loose of ['Dec 25 2099', '1', '2099', 'tomorrow', '2099-12-31T10', 42, null])
      expect(parseTimestampInput(loose)).toBeNaN()
  })
})
