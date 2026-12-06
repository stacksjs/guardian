#!/usr/bin/env bun
/**
 * Sync and verify upstream zig-waf/console shared STX components and CSS tokens (stacksjs/guardian#52).
 *
 * Keeps Guardian's Web Firewall workspace backed by the exact same STX components and
 * design tokens embedded in zig-wafd. Run with `--check` in CI to verify integrity
 * against manifest.json (and byte-for-byte parity with upstream zig-waf/console when present).
 */
import { createHash } from 'node:crypto'
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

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
  files: Record<string, { upstream: string, local: string, sha256: string }>
}

function sha256(bytes: Uint8Array): string {
  return createHash('sha256').update(bytes).digest('hex')
}

export function resolveUpstreamWafConsoleDir(): string | null {
  const candidates = [
    process.env.GUARDIAN_ZIG_WAF_CONSOLE,
    path.resolve(root, '..', '..', 'Libraries', 'zig-waf', 'console'),
    path.resolve(root, '..', 'zig-waf', 'console'),
  ].filter((p): p is string => Boolean(p))

  for (const candidate of candidates) {
    if (fs.existsSync(path.join(candidate, 'package.json')) && fs.existsSync(path.join(candidate, 'src', 'index.ts')))
      return candidate
  }
  return null
}

function runSync(checkOnly: boolean): void {
  const upstreamDir = resolveUpstreamWafConsoleDir()

  if (checkOnly) {
    if (!fs.existsSync(MANIFEST_PATH))
      throw new Error(`Missing ${MANIFEST_PATH}. Run 'bun scripts/sync-waf-console.ts'.`)
    const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, 'utf8')) as WafConsoleManifest
    for (const entry of SHARED_WAF_CONSOLE_FILES) {
      const localPath = path.join(DEST_DIR, entry.local)
      if (!fs.existsSync(localPath))
        throw new Error(`Missing synced zig-waf/console file: ${localPath}`)
      const localBytes = fs.readFileSync(localPath)
      const recorded = manifest.files[entry.key]?.sha256
      if (sha256(localBytes) !== recorded)
        throw new Error(`Digest mismatch for ${entry.local}. Re-run 'bun scripts/sync-waf-console.ts'.`)
      if (upstreamDir) {
        const upPath = path.join(upstreamDir, entry.upstream)
        const upBytes = fs.readFileSync(upPath)
        if (Buffer.compare(localBytes, upBytes) !== 0)
          throw new Error(`Synced ${entry.local} drifted from upstream ${upPath}. Re-run 'bun scripts/sync-waf-console.ts'.`)
      }
    }
    console.log(
      `zig-waf/console sync check passed (${SHARED_WAF_CONSOLE_FILES.length} files, upstream=${upstreamDir ? 'verified' : 'manifest-only'}).`,
    )
    return
  }

  if (!upstreamDir) {
    throw new Error(
      'Unable to locate upstream zig-waf/console checkout. Set GUARDIAN_ZIG_WAF_CONSOLE=/path/to/zig-waf/console.',
    )
  }

  fs.mkdirSync(DEST_DIR, { recursive: true })
  const files: WafConsoleManifest['files'] = {}
  for (const entry of SHARED_WAF_CONSOLE_FILES) {
    const srcPath = path.join(upstreamDir, entry.upstream)
    const dstPath = path.join(DEST_DIR, entry.local)
    const bytes = fs.readFileSync(srcPath)
    fs.writeFileSync(dstPath, bytes)
    files[entry.key] = {
      upstream: entry.upstream,
      local: entry.local,
      sha256: sha256(bytes),
    }
  }

  const manifest: WafConsoleManifest = {
    package: '@zig-utils/waf-console',
    upstreamDir: 'zig-utils/zig-waf/console',
    files,
  }
  fs.writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, 'utf8')
  console.log(`Synced ${SHARED_WAF_CONSOLE_FILES.length} files from ${upstreamDir} to ${DEST_DIR}.`)
}

if (import.meta.main) {
  runSync(process.argv.includes('--check'))
}
