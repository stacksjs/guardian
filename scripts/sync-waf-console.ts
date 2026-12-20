#!/usr/bin/env bun
/**
 * Sync and verify upstream zig-waf/console shared STX components and CSS tokens (stacksjs/guardian#52).
 *
 * Keeps Guardian's Web Firewall workspace backed by the exact same STX components and
 * design tokens embedded in zig-wafd. A sync copies them from a clean zig-waf checkout and records
 * its commit in manifest.json; `--check` verifies them against the recorded digests and, with a
 * checkout at hand, against zig-waf at that commit (scripts/lib/zig-waf-upstream.ts).
 */
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'
import { cleanHeadCommit, resolveZigWafRepo, upstreamFileAt, ZIG_WAF_REPOSITORY } from './lib/zig-waf-upstream'

const root = path.resolve(import.meta.dir, '..')
const DEST_DIR = path.join(root, 'resources', 'components', 'waf-console')
const MANIFEST_PATH = path.join(DEST_DIR, 'manifest.json')

export const SHARED_WAF_CONSOLE_FILES: ReadonlyArray<{ key: string, upstream: string, local: string }> = [
  { key: 'tokensCss', upstream: 'src/styles/tokens.css', local: 'tokens.css' },
  { key: 'liveEventStream', upstream: 'src/components/events/LiveEventStream.stx', local: 'LiveEventStream.stx' },
  { key: 'transactionDetail', upstream: 'src/components/events/TransactionDetail.stx', local: 'TransactionDetail.stx' },
  { key: 'exclusionWizard', upstream: 'src/components/exclusions/ExclusionWizard.stx', local: 'ExclusionWizard.stx' },
  { key: 'blastRadiusPreview', upstream: 'src/components/exclusions/BlastRadiusPreview.stx', local: 'BlastRadiusPreview.stx' },
  { key: 'replayValidation', upstream: 'src/components/exclusions/ReplayValidation.stx', local: 'ReplayValidation.stx' },
  { key: 'rulesetEditor', upstream: 'src/components/rulesets/RulesetEditor.stx', local: 'RulesetEditor.stx' },
  { key: 'versionDiff', upstream: 'src/components/rulesets/VersionDiff.stx', local: 'VersionDiff.stx' },
  { key: 'rolloutProgress', upstream: 'src/components/rulesets/RolloutProgress.stx', local: 'RolloutProgress.stx' },
  { key: 'fleetOverview', upstream: 'src/components/fleet/FleetOverview.stx', local: 'FleetOverview.stx' },
]

export interface WafConsoleManifest {
  package: string
  upstreamDir: string
  /** The zig-waf commit the files were copied from. */
  upstreamCommit: string
  files: Record<string, { upstream: string, local: string, sha256: string }>
}

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex')
}

/** A shared file's path in the zig-waf repository. */
function repoPath(entry: { upstream: string }): string {
  return `console/${entry.upstream}`
}

export function readWafConsoleManifest(): WafConsoleManifest {
  if (!fs.existsSync(MANIFEST_PATH))
    throw new Error(`Missing ${MANIFEST_PATH}. Run 'bun scripts/sync-waf-console.ts'.`)
  return JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8')) as WafConsoleManifest
}

/**
 * What is wrong with the synced files: each must match its recorded digest and, when a zig-waf
 * checkout is at hand, be byte for byte the upstream file at the recorded commit.
 */
export function checkWafConsole(): { problems: string[], upstream: 'verified' | 'manifest-only' } {
  const manifest = readWafConsoleManifest()
  const repo = resolveZigWafRepo()
  const problems: string[] = []
  for (const entry of SHARED_WAF_CONSOLE_FILES) {
    const localPath = path.join(DEST_DIR, entry.local)
    if (!fs.existsSync(localPath)) {
      problems.push(`Missing synced zig-waf/console file: ${localPath}`)
      continue
    }
    const localBytes = fs.readFileSync(localPath)
    if (sha256(localBytes) !== manifest.files[entry.key]?.sha256)
      problems.push(`Digest mismatch for ${entry.local}. Re-run 'bun scripts/sync-waf-console.ts'.`)
    if (repo && Buffer.compare(localBytes, upstreamFileAt(repo, manifest.upstreamCommit, repoPath(entry))) !== 0)
      problems.push(`${entry.local} differs from ${repoPath(entry)} at zig-waf ${manifest.upstreamCommit.slice(0, 12)}. Re-run 'bun scripts/sync-waf-console.ts'.`)
  }
  return { problems, upstream: repo ? 'verified' : 'manifest-only' }
}

function runSync(checkOnly: boolean): void {
  if (checkOnly) {
    const { problems, upstream } = checkWafConsole()
    if (problems.length > 0)
      throw new Error(problems.join('\n'))
    const { upstreamCommit } = readWafConsoleManifest()
    console.log(`zig-waf/console sync check passed (${SHARED_WAF_CONSOLE_FILES.length} files, zig-waf ${upstreamCommit.slice(0, 12)}, upstream=${upstream}).`)
    return
  }

  const repo = resolveZigWafRepo()
  if (!repo)
    throw new Error('Unable to locate a zig-waf checkout. Set GUARDIAN_ZIG_WAF=/path/to/zig-waf.')
  const commit = cleanHeadCommit(repo, SHARED_WAF_CONSOLE_FILES.map(repoPath))

  fs.mkdirSync(DEST_DIR, { recursive: true })
  const files: WafConsoleManifest['files'] = {}
  for (const entry of SHARED_WAF_CONSOLE_FILES) {
    const bytes = upstreamFileAt(repo, commit, repoPath(entry))
    fs.writeFileSync(path.join(DEST_DIR, entry.local), bytes)
    files[entry.key] = {
      upstream: entry.upstream,
      local: entry.local,
      sha256: sha256(bytes),
    }
  }

  const manifest: WafConsoleManifest = {
    package: '@zig-utils/waf-console',
    upstreamDir: `${ZIG_WAF_REPOSITORY}/console`,
    upstreamCommit: commit,
    files,
  }
  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
  console.log(`Synced ${SHARED_WAF_CONSOLE_FILES.length} files from zig-waf ${commit.slice(0, 12)} to ${DEST_DIR}.`)
}

if (import.meta.main) {
  runSync(process.argv.includes('--check'))
}
