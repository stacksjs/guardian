import { afterAll, beforeAll, describe, expect, it } from 'bun:test'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { checkSpecSource } from '../../scripts/generate-waf-client'
import { cleanHeadCommit, resolveZigWafRepo, upstreamFileAt } from '../../scripts/lib/zig-waf-upstream'

/** A throwaway zig-waf look-alike: a git repository holding a spec and a console package. */
const repo = mkdtempSync(join(tmpdir(), 'guardian-zig-waf-'))
const previous = process.env.GUARDIAN_ZIG_WAF

function git(...args: string[]): string {
  const result = Bun.spawnSync(['git', '-C', repo, ...args], { stdout: 'pipe', stderr: 'pipe', timeout: 30_000 })
  expect(result.exitCode).toBe(0)
  return result.stdout.toString().trim()
}

function commitSpec(text: string): string {
  writeFileSync(join(repo, 'src/api-v1.json'), text)
  git('add', '-A')
  git('-c', 'user.name=t', '-c', 'user.email=t@example.test', 'commit', '-q', '-m', 'spec')
  return git('rev-parse', 'HEAD')
}

const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex')

describe('vendored zig-waf files are checked against the commit they came from', () => {
  let first = ''
  let second = ''

  beforeAll(() => {
    mkdirSync(join(repo, 'src'), { recursive: true })
    mkdirSync(join(repo, 'console'), { recursive: true })
    writeFileSync(join(repo, 'console/package.json'), '{}')
    git('init', '-q')
    first = commitSpec('{"v":1}\n')
    second = commitSpec('{"v":2}\n')
    process.env.GUARDIAN_ZIG_WAF = repo
  })

  afterAll(() => {
    if (previous === undefined)
      delete process.env.GUARDIAN_ZIG_WAF
    else
      process.env.GUARDIAN_ZIG_WAF = previous
    rmSync(repo, { recursive: true, force: true })
  })

  it('reads a file as it was at the recorded commit, after the checkout has moved on', () => {
    expect(resolveZigWafRepo()).toBe(repo)
    expect(upstreamFileAt(repo, first, 'src/api-v1.json').toString()).toBe('{"v":1}\n')
    expect(upstreamFileAt(repo, second, 'src/api-v1.json').toString()).toBe('{"v":2}\n')
    expect(() => upstreamFileAt(repo, 'main', 'src/api-v1.json')).toThrow('not a full commit id')
  })

  it('records no commit for files with changes not committed', () => {
    expect(cleanHeadCommit(repo, ['src/api-v1.json'])).toBe(second)
    writeFileSync(join(repo, 'src/api-v1.json'), '{"v":3}\n')
    expect(() => cleanHeadCommit(repo, ['src/api-v1.json'])).toThrow('uncommitted changes')
    git('checkout', '-q', '--', 'src/api-v1.json')
  })

  it('accepts the spec as recorded, and names a copy that drifted from its digest or its commit', () => {
    const source = { repository: 'zig-utils/zig-waf', path: 'src/api-v1.json', commit: first, sha256: sha256('{"v":1}\n') }
    expect(checkSpecSource(Buffer.from('{"v":1}\n'), source)).toEqual([])
    const edited = checkSpecSource(Buffer.from('{"v":9}\n'), source)
    expect(edited).toHaveLength(2)
    expect(edited[0]).toContain('does not match the digest')
    expect(edited[1]).toContain(`at zig-waf ${first.slice(0, 12)}`)
    // A copy of the newer upstream spec, recorded as if it came from the older commit, is caught too.
    expect(checkSpecSource(Buffer.from('{"v":2}\n'), { ...source, sha256: sha256('{"v":2}\n') })).toHaveLength(1)
  })
})
