import { describe, expect, it } from 'bun:test'
import { formatBytes, formatDate, formatDateTime, isoInstant, parseInstant } from '../../resources/functions/format'

describe('formatDateTime', () => {
  it('reads every spelling Guardian stores as the same UTC instant', () => {
    for (const stored of ['2026-12-20T16:22:14.313Z', '2026-12-20T16:22:14.313', '2026-12-20 16:22:14'])
      expect(formatDateTime(stored)).toBe('20 Dec 2026, 16:22 UTC')
  })

  it('moves a time given in another zone to UTC', () => {
    expect(formatDateTime('2026-12-20T18:22:00+02:00')).toBe('20 Dec 2026, 16:22 UTC')
    expect(formatDateTime('2027-01-01T00:30:00-05:00')).toBe('1 Jan 2027, 05:30 UTC')
  })

  it('shows a value that is not a time as it is, and none as asked', () => {
    expect(formatDateTime('pending')).toBe('pending')
    expect(formatDateTime(null, 'Never')).toBe('Never')
    expect(formatDateTime('', 'Never')).toBe('Never')
    expect(formatDateTime(undefined)).toBe('')
  })
})

describe('formatDate', () => {
  it('shows a due date as a day, without moving it', () => {
    expect(formatDate('2026-01-15')).toBe('15 Jan 2026')
    expect(formatDate('2026-12-31T23:59:59Z')).toBe('31 Dec 2026')
    expect(formatDate(null, 'n/a')).toBe('n/a')
  })
})

describe('isoInstant', () => {
  it('gives the exact instant for a datetime attribute, with its zone', () => {
    expect(isoInstant('2026-12-20 16:22:14')).toBe('2026-12-20T16:22:14.000Z')
    expect(isoInstant('not a time')).toBe('')
    expect(parseInstant(42)).toBeNull()
  })
})

describe('formatBytes', () => {
  it('uses the largest binary unit with at most one decimal', () => {
    expect(formatBytes(0)).toBe('0 B')
    expect(formatBytes(1023)).toBe('1023 B')
    expect(formatBytes(1024)).toBe('1 KB')
    expect(formatBytes(1536)).toBe('1.5 KB')
    expect(formatBytes(50 * 1024 * 1024)).toBe('50 MB')
    expect(formatBytes(2.25 * 1024 ** 3)).toBe('2.3 GB')
    expect(formatBytes('2048')).toBe('2 KB')
  })

  it('says so when the size is unknown', () => {
    expect(formatBytes(null)).toBe('unknown size')
    expect(formatBytes(-1, 'n/a')).toBe('n/a')
    expect(formatBytes('lots')).toBe('unknown size')
  })
})
