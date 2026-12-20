/**
 * The zig-waf checkout that Guardian's vendored zig-waf files come from: the OpenAPI document
 * (app/Guardian/waf-api-v1.json) and the shared console components (resources/components/waf-console).
 *
 * Each vendored piece records the zig-waf commit it was copied from. A check reads the upstream
 * file at that commit with `git show`, not from the working tree, so it verifies the copy against
 * its recorded source whatever the checkout has moved on to. The checkout is `GUARDIAN_ZIG_WAF`,
 * else the parent of `GUARDIAN_ZIG_WAF_CONSOLE`, else a sibling zig-waf checkout. Without one a
 * check verifies the recorded digests only, unless `GUARDIAN_REQUIRE_ZIG_WAF=1`, which CI sets
 * after checking zig-waf out, makes a missing checkout an error.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

const root = path.resolve(import.meta.dir, '..', '..')

export const ZIG_WAF_REPOSITORY = 'zig-utils/zig-waf'

/** Whether this run must compare against upstream: set by the CI job that checks zig-waf out. */
export const ZIG_WAF_REQUIRED = process.env.GUARDIAN_REQUIRE_ZIG_WAF === '1'

/** The zig-waf checkout to compare against, or null when there is none. */
export function resolveZigWafRepo(): string | null {
  const candidates = [
    process.env.GUARDIAN_ZIG_WAF,
    process.env.GUARDIAN_ZIG_WAF_CONSOLE ? path.dirname(path.resolve(process.env.GUARDIAN_ZIG_WAF_CONSOLE)) : undefined,
    path.resolve(root, '..', '..', 'Libraries', 'zig-waf'),
    path.resolve(root, '..', 'zig-waf'),
  ].filter((p): p is string => Boolean(p))
  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, '.git')) && fs.existsSync(path.join(candidate, 'console', 'package.json')))
      return candidate
  }
  if (ZIG_WAF_REQUIRED)
    throw new Error('GUARDIAN_REQUIRE_ZIG_WAF is set, but no zig-waf checkout was found. Set GUARDIAN_ZIG_WAF to one.')
  return null
}

function git(repo: string, args: string[]): { ok: boolean, stdout: Buffer, stderr: string } {
  const result = Bun.spawnSync(['git', '-C', repo, ...args], { stdout: 'pipe', stderr: 'pipe', timeout: 30_000 })
  return { ok: result.exitCode === 0, stdout: Buffer.from(result.stdout), stderr: result.stderr.toString().trim() }
}

/** The bytes of `file` (relative to the repository root) at `commit`. */
export function upstreamFileAt(repo: string, commit: string, file: string): Buffer {
  if (!/^[0-9a-f]{40}$/.test(commit))
    throw new Error(`The recorded zig-waf commit "${commit}" is not a full commit id.`)
  const shown = git(repo, ['show', `${commit}:${file}`])
  if (!shown.ok)
    throw new Error(`Cannot read ${file} at zig-waf ${commit.slice(0, 12)} in ${repo}: ${shown.stderr}. Fetch zig-waf so the checkout has that commit.`)
  return shown.stdout
}

/** The commit the checkout is at, refusing one whose `files` have changes not committed. */
export function cleanHeadCommit(repo: string, files: string[]): string {
  const status = git(repo, ['status', '--porcelain', '--', ...files])
  if (!status.ok)
    throw new Error(`git status failed in ${repo}: ${status.stderr}`)
  if (status.stdout.toString().trim())
    throw new Error(`The zig-waf checkout at ${repo} has uncommitted changes to the vendored files, so there is no commit to record:\n${status.stdout.toString().trim()}`)
  const head = git(repo, ['rev-parse', 'HEAD'])
  if (!head.ok)
    throw new Error(`git rev-parse failed in ${repo}: ${head.stderr}`)
  return head.stdout.toString().trim()
}
