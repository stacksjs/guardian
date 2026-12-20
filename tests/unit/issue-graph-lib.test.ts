import { afterEach, describe, expect, it } from 'bun:test'
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { GhError, loadBodies, localPathIn, retryable } from '../../scripts/issues/lib'

const LIB = join(import.meta.dir, '../../scripts/issues/lib.ts')
const fixtures: string[] = []
afterEach(() => {
  for (const dir of fixtures.splice(0)) rmSync(dir, { recursive: true, force: true })
})

/**
 * Call gh() in a child process whose PATH holds a fake gh running `script` and the system
 * directories only, so the real gh, and the account it is signed in to, cannot be reached.
 * Bun resolves a spawned command against the environment it started with, so the PATH has to be
 * set for a new process rather than changed in this one.
 */
function callFakeGh(script: string, call: string): { status: number | null, timedOut: boolean, message: string, ms: number } {
  const dir = mkdtempSync(join(tmpdir(), 'guardian-gh-'))
  fixtures.push(dir)
  writeFileSync(join(dir, 'gh'), `#!/bin/sh\n${script}\n`)
  chmodSync(join(dir, 'gh'), 0o755)
  const env = { PATH: `${dir}:/usr/bin:/bin`, HOME: dir }
  expect(Bun.which('gh', { PATH: env.PATH })).toBe(join(dir, 'gh'))
  const probe = `import { gh } from ${JSON.stringify(LIB)}
const started = Date.now()
try { ${call}; console.log(JSON.stringify({ status: 0, timedOut: false, message: 'succeeded', ms: Date.now() - started })) }
catch (e) { console.log(JSON.stringify({ status: e.status, timedOut: e.timedOut, message: e.message, ms: Date.now() - started })) }`
  const run = Bun.spawnSync([process.execPath, '-e', probe], { env, stdout: 'pipe', stderr: 'pipe', timeout: 60_000, killSignal: 'SIGKILL' })
  expect(run.exitCode).toBe(0)
  return JSON.parse(run.stdout.toString())
}

describe('calling gh', () => {
  it('kills a call that hangs, and says so', () => {
    const result = callFakeGh('sleep 30', `gh(['issue', 'list'], undefined, 300)`)
    expect(result).toMatchObject({ status: null, timedOut: true })
    expect(result.message).toContain('timed out after 0.3s')
    expect(result.ms).toBeLessThan(10_000)
  })

  it('reads the HTTP status gh printed', () => {
    const result = callFakeGh('echo "HTTP 422: Validation Failed" >&2; exit 1', `gh(['label', 'create', 'x'])`)
    expect(result).toMatchObject({ status: 422, timedOut: false })
    expect(result.message).toContain('Validation Failed')
  })
})

describe('which failures are tried again', () => {
  const failure = (status: number | null, message = 'failed', timedOut = false) => new GhError(message, status, timedOut)

  it('always tries a rate limit again, which refused the call before doing anything', () => {
    expect(retryable(failure(429), false)).toBe(true)
    expect(retryable(failure(403, 'HTTP 403: API rate limit exceeded'), false)).toBe(true)
  })

  it('never tries a client error again, which fails the same way every time', () => {
    for (const status of [400, 401, 403, 404, 422])
      expect(retryable(failure(status), true)).toBe(false)
  })

  it('tries a server error, timeout or lost connection again only when repeating is safe', () => {
    for (const error of [failure(502), failure(null, 'timed out', true), failure(null, 'connection reset')]) {
      expect(retryable(error, true)).toBe(true)
      expect(retryable(error, false)).toBe(false)
    }
  })

  it('does not try an error that is not gh\'s again', () => {
    expect(retryable(new Error('bad JSON'), true)).toBe(false)
  })
})

describe('issue bodies', () => {
  const body = (text: string) => ({ key: 'P0.01', goal: 'A goal', refs: [text] })

  it('refuse a path on someone\'s machine, which would be published in the issue', () => {
    expect(localPathIn(body('~/Code/Libraries/zig-waf/src/phrase.zig'))).toBe('~/Code/Libraries/zig-waf/src/phrase.zig')
    expect(localPathIn(body('see /Users/someone/Code/app'))).toBe('see /Users/someone/Code/app')
    expect(localPathIn(body('(/home/someone/src)'))).toBe('(/home/someone/src)')
  })

  it('accept references to repositories and to paths inside this one', () => {
    expect(localPathIn(body('zig-utils/zig-waf:src/phrase.zig'))).toBeNull()
    expect(localPathIn(body('app/Guardian/rows.ts'))).toBeNull()
    expect(localPathIn(body('Zig std lib/std/tar.zig'))).toBeNull()
    expect(localPathIn(body('the daemon reads `~guardian` nothing'))).toBeNull()
  })

  it('name no local path in any body this repository holds', () => {
    expect(loadBodies().size).toBeGreaterThan(0)
  })
})
