import { describe, expect, it } from 'bun:test'
import { flag, jsonArray, jsonColumn, jsonObject } from '../../app/Guardian/rows'

describe('JSON column readers', () => {
  it('read text the way SQLite returns it, and values a driver already parsed', () => {
    expect(jsonColumn('{"a":1}', {})).toEqual({ a: 1 })
    expect(jsonColumn({ a: 1 }, {})).toEqual({ a: 1 })
    expect(jsonArray('[1,2]')).toEqual([1, 2])
    expect(jsonArray([1, 2])).toEqual([1, 2])
    expect(jsonObject('{"a":1}')).toEqual({ a: 1 })
    expect(jsonObject({ a: 1 })).toEqual({ a: 1 })
  })

  it('read an empty or damaged column as the fallback rather than throwing', () => {
    for (const raw of [null, undefined, '', '{not json'])
      expect(jsonColumn(raw, 'fallback')).toBe('fallback')
    for (const raw of [null, undefined, '', '{not json'])
      expect(jsonArray(raw)).toEqual([])
    for (const raw of [null, undefined, '', '{not json'])
      expect(jsonObject(raw)).toBeNull()
  })

  it('refuse a value of the wrong shape, so a reader always returns what its type says', () => {
    expect(jsonArray('{"a":1}')).toEqual([])
    expect(jsonArray({ a: 1 })).toEqual([])
    expect(jsonObject('[1,2]')).toBeNull()
    expect(jsonObject([1, 2])).toBeNull()
    expect(jsonObject('3')).toBeNull()
    expect(jsonObject('null')).toBeNull()
  })
})

describe('flag', () => {
  it('reads a boolean column from any driver', () => {
    expect(flag(1)).toBe(true)
    expect(flag(true)).toBe(true)
    for (const raw of [0, false, null, undefined, '1', 2])
      expect(flag(raw)).toBe(false)
  })
})
