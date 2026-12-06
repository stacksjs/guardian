#!/usr/bin/env bun
/**
 * Build Guardian's macOS `.app` bundle layout with compiled launcher/agent and entitlements (P11.01).
 *
 * Reminder: no public release or 1.0 of the desktop app without maintainer approval.
 * Signing uses the Developer ID SHA-1 hash from `GUARDIAN_SIGNING_IDENTITY` when set.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

const root = path.resolve(import.meta.dir, '..')
const appDir = path.join(root, 'storage', 'framework', 'desktop', 'macos', 'Guardian.app')
const contentsDir = path.join(appDir, 'Contents')
const macosDir = path.join(contentsDir, 'MacOS')
const resourcesDir = path.join(contentsDir, 'Resources')

fs.mkdirSync(macosDir, { recursive: true })
fs.mkdirSync(resourcesDir, { recursive: true })

const launcherEntry = path.join(root, 'app', 'Desktop', 'launcher.ts')
const outBinary = path.join(macosDir, 'Guardian')

console.log('Compiling Guardian desktop launcher + bundled agent...')
const compile = Bun.spawnSync(['bun', 'build', '--compile', '--no-compile-autoload-bunfig', '--no-compile-autoload-dotenv', '--outfile', outBinary, launcherEntry], {
  cwd: root,
  stdout: 'inherit',
  stderr: 'inherit',
})
if (compile.exitCode !== 0) {
  console.error('Failed to compile Guardian desktop binary.')
  process.exit(compile.exitCode ?? 1)
}
fs.chmodSync(outBinary, 0o755)

// Copy PrivacyInfo.xcprivacy into Contents/Resources
fs.copyFileSync(
  path.join(root, 'app', 'Desktop', 'PrivacyInfo.xcprivacy'),
  path.join(resourcesDir, 'PrivacyInfo.xcprivacy'),
)

const identity = process.env.GUARDIAN_SIGNING_IDENTITY?.trim()
if (identity && process.platform === 'darwin') {
  console.log(`Signing ${appDir} with identity ${identity}...`)
  const sign = Bun.spawnSync([
    'codesign',
    '--force',
    '--deep',
    '--options',
    'runtime',
    '--entitlements',
    path.join(root, 'app', 'Desktop', 'Entitlements.plist'),
    '--sign',
    identity,
    appDir,
  ], { stdout: 'inherit', stderr: 'inherit' })
  if (sign.exitCode !== 0) {
    console.error('codesign failed.')
    process.exit(sign.exitCode ?? 1)
  }
}
else {
  console.log('Skipping codesign (set GUARDIAN_SIGNING_IDENTITY to a Developer ID SHA-1 to sign).')
}

console.log(`Built ${appDir}`)
