import { describe, expect, it } from 'bun:test'
import { compiledPatternCount, compileGlob, pathExclusions, shouldExcludePath } from '../src/index'

/** The regular expression exclusion globs used to become, kept here as the reference. */
function referenceMatch(pattern: string, target: string): boolean {
  const escaped = pattern
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*\*\//g, '\u0001')
    .replace(/\*\*/g, '\u0002')
    .replace(/\*/g, '[^/]*')
    .replace(/\?/g, '[^/]')
    .replace(/\u0001/g, '(?:.*/)?')
    .replace(/\u0002/g, '.*')
  return new RegExp(`^(?:.*/)?${escaped}$`).test(target)
}

/** A small deterministic generator, so a failure names a case that can be run again. */
function generator(seed: number): () => number {
  let x = seed
  return () => {
    x = (x * 1103515245 + 12345) & 0x7FFFFFFF
    return x / 0x80000000
  }
}

describe('exclusion globs', () => {
  it('match exactly what the regular expressions they replace matched', () => {
    const random = generator(42)
    const pick = <T>(items: readonly T[]) => items[Math.floor(random() * items.length)]!
    const patternPieces = ['a', 'b', '.', '/', '*', '?', '**', '**/', '[', '+'] as const
    const pathPieces = ['a', 'b', '.', '/', '[', '+', 'ab'] as const
    let compared = 0
    for (let p = 0; p < 1500; p++) {
      let pattern = ''
      for (let i = 1 + Math.floor(random() * 6); i > 0; i--)
        pattern += pick(patternPieces)
      if (!pattern.includes('*') && !pattern.includes('?'))
        continue
      for (let t = 0; t < 12; t++) {
        let target = ''
        for (let i = Math.floor(random() * 10); i > 0; i--)
          target += pick(pathPieces)
        const expected = referenceMatch(pattern, target)
        expect({ pattern, target, match: shouldExcludePath(target, null, [pattern]) }).toEqual({ pattern, target, match: expected })
        // With no room to cache, every state is worked out as it is reached: the same answers.
        expect({ pattern, target, match: compileGlob(pattern, 0)(target) }).toEqual({ pattern, target, match: expected })
        compared++
      }
    }
    expect(compared).toBeGreaterThan(5000)
  })

  it('match the everyday patterns as before, folders and all', () => {
    const cases: Array<[string, string, boolean]> = [
      ['**/node_modules/**', '/srv/app/node_modules/pkg/index.js', true],
      ['**/node_modules/**', '/srv/app/node_modules_old/x.js', false],
      ['*.log', '/var/log/app.log', true],
      ['*.log', '/var/log/app.log.1', false],
      ['build/*.js', '/srv/build/app.js', true],
      ['build/*.js', '/srv/build/sub/app.js', false],
      ['cache/?.bin', '/srv/cache/a.bin', true],
      ['cache/?.bin', '/srv/cache/ab.bin', false],
      ['C:\\Users\\*\\AppData\\**', 'C:\\Users\\ann\\AppData\\Local\\x.dat', true],
    ]
    for (const [pattern, target, expected] of cases)
      expect({ pattern, target, match: shouldExcludePath(target, null, [pattern]) }).toEqual({ pattern, target, match: expected })
    const folders = pathExclusions(null, ['**/node_modules/**', 'cache/*'])
    expect(folders.prunes('/srv/app/node_modules')).toBe(true)
    expect(folders.prunes('/srv/cache')).toBe(true)
    expect(folders.prunes('/srv/cachet')).toBe(false)
  })

  it('take time in proportion to the path, however the pattern piles up wildcards', () => {
    const pattern = `${'**/'.repeat(40)}x`
    const deep = `${'a/'.repeat(2000)}b`
    const started = performance.now()
    expect(shouldExcludePath(deep, null, [pattern])).toBe(false)
    expect(shouldExcludePath(`${deep}/x`, null, [pattern])).toBe(true)
    expect(shouldExcludePath(deep, null, [`${'*a'.repeat(100)}*c`])).toBe(false)
    expect(performance.now() - started).toBeLessThan(1000)
  })

  it('keep a limited number of compiled patterns, whatever is asked for', () => {
    for (let i = 0; i < 3000; i++)
      expect(shouldExcludePath(`/srv/file-${i}`, null, [`**/file-${i}`])).toBe(true)
    expect(compiledPatternCount()).toBeLessThanOrEqual(1024)
  })
})
