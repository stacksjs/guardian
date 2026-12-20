import { describe, expect, it } from 'bun:test'
import { readdirSync, readFileSync } from 'node:fs'
import path from 'node:path'

const views = path.resolve(import.meta.dir, '../../resources/views/dashboard')

describe('dashboard tables', () => {
  it('are named by a caption, and every header cell says which way it heads', () => {
    let tables = 0
    for (const page of readdirSync(views).filter(f => f.endsWith('.stx'))) {
      const source = readFileSync(path.join(views, page), 'utf8')
      for (const match of source.matchAll(/<table\b[^>]*>([\s\S]*?)<\/table>/g)) {
        tables++
        const table = match[0]
        const line = source.slice(0, match.index).split('\n').length
        expect({ at: `${page}:${line}`, caption: /^\s*<caption\b[^>]*>[^<]+<\/caption>/.test(match[1]!) }).toEqual({ at: `${page}:${line}`, caption: true })
        for (const th of table.match(/<th\b[^>]*>/g) ?? [])
          expect({ at: `${page}:${line}`, th, scoped: /\bscope="(?:col|row)"/.test(th) }).toEqual({ at: `${page}:${line}`, th, scoped: true })
      }
    }
    expect(tables).toBeGreaterThanOrEqual(13)
  })
})
