#!/usr/bin/env bun
/**
 * Compile standalone single-file `guardian` CLI binaries for macOS and Linux (P10.05).
 *
 * Usage:
 *   bun scripts/build-cli.ts [--target bun-darwin-arm64] [--all]
 *
 * Beside the binaries it writes SHA256SUMS for the ones this run built, in the format
 * `shasum -a 256 -c SHA256SUMS` (or `sha256sum -c`) checks, so a downloaded binary can be checked
 * against the sums published with it.
 */
import { createHash } from 'node:crypto'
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

const built: string[] = []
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
  built.push(outfile)
  console.log(`Built ${outfile}`)
}

/** One `sha256sum` line, hashed in chunks so a 60 MB binary is never held in memory twice. */
function checksumLine(file: string): string {
  const hash = createHash('sha256')
  const fd = fs.openSync(file, 'r')
  const chunk = Buffer.alloc(1 << 20)
  try {
    for (let read = fs.readSync(fd, chunk); read > 0; read = fs.readSync(fd, chunk))
      hash.update(chunk.subarray(0, read))
  }
  finally {
    fs.closeSync(fd)
  }
  return `${hash.digest('hex')}  ${path.basename(file)}`
}

const sums = path.join(outDir, 'SHA256SUMS')
fs.writeFileSync(sums, `${built.map(checksumLine).join('\n')}\n`)
const check = Bun.spawnSync(['shasum', '-a', '256', '-c', 'SHA256SUMS'], { cwd: outDir, stdout: 'pipe', stderr: 'pipe' })
if (check.exitCode !== 0) {
  console.error(`SHA256SUMS does not verify:\n${check.stdout.toString()}${check.stderr.toString()}`)
  process.exit(1)
}
console.log(`Wrote ${sums}`)
