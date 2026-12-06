#!/usr/bin/env bun
/**
 * Compile standalone single-file `guardian` CLI binaries for macOS and Linux (P10.05).
 *
 * Usage:
 *   bun scripts/build-cli.ts [--target bun-darwin-arm64] [--all]
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

const TARGETS = [
  { bunTarget: 'bun-darwin-arm64', slug: 'guardian-darwin-arm64' },
  { bunTarget: 'bun-darwin-x64', slug: 'guardian-darwin-x64' },
  { bunTarget: 'bun-linux-x64', slug: 'guardian-linux-x64' },
  { bunTarget: 'bun-linux-arm64', slug: 'guardian-linux-arm64' },
] as const

const root = path.resolve(import.meta.dir, '..')
const entry = path.join(root, 'packages', 'cli', 'bin', 'guardian.ts')
const outDir = path.join(root, 'storage', 'framework', 'runtime', 'cli-bin')
fs.mkdirSync(outDir, { recursive: true })

const args = process.argv.slice(2)
const buildAll = args.includes('--all')
const requestedIdx = args.indexOf('--target')
const requested = requestedIdx >= 0 ? args[requestedIdx + 1] : null

const currentTarget = `bun-${process.platform === 'darwin' ? 'darwin' : 'linux'}-${process.arch === 'arm64' ? 'arm64' : 'x64'}`
const selected = buildAll
  ? TARGETS
  : TARGETS.filter(t => t.bunTarget === (requested ?? currentTarget))

if (selected.length === 0) {
  console.error(`Unknown target "${requested}". Available: ${TARGETS.map(t => t.bunTarget).join(', ')}`)
  process.exit(1)
}

for (const target of selected) {
  const outfile = path.join(outDir, target.slug)
  console.log(`Building ${target.slug} (${target.bunTarget})...`)
  const proc = Bun.spawnSync(
    ['bun', 'build', '--compile', '--no-compile-autoload-bunfig', '--no-compile-autoload-dotenv', `--target=${target.bunTarget}`, '--outfile', outfile, entry],
    { cwd: root, stdout: 'inherit', stderr: 'inherit' },
  )
  if (proc.exitCode !== 0) {
    console.error(`Failed to build ${target.slug}`)
    process.exit(proc.exitCode ?? 1)
  }
  fs.chmodSync(outfile, 0o755)
  console.log(`Built ${outfile}`)
}
