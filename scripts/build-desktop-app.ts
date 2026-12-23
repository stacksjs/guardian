#!/usr/bin/env bun
/**
 * Build Guardian.app (P11.01), in `storage/framework/desktop/macos` or the folder `--out-dir <dir>`
 * names. The framework builds the app `config/desktop.ts` describes; this adds the scan engine, the
 * Endpoint Security extension and Guardian's own signatures.
 *
 * Reminder: no public release or 1.0 of the desktop app without maintainer approval.
 * Signing uses the Developer ID SHA-1 hash from `GUARDIAN_SIGNING_IDENTITY` when set. Without it the
 * app carries the framework's development signature, which runs on this Mac only.
 *
 * `GUARDIAN_ZAV_REPO` names the zig-anti-virus checkout whose engine the app scans with: its module
 * is compiled in, and its library is shipped in Contents/Resources and signed with the app. See
 * scripts/native-engine.ts.
 *
 * Endpoint Security blocking mode (P11.09) is embedded only when `GUARDIAN_ES_HELPER` names a
 * `zav-es-helper` built by zig-anti-virus (`zig build es-helper`):
 *   GUARDIAN_ES_HELPER     path to zav-es-helper (required to embed the extension)
 *   GUARDIAN_ES_DATABASE   .zavdb shipped in the extension (optional; else the system copy)
 *   GUARDIAN_TEAM_ID       Apple team id, for the application-identifier entitlements
 *   GUARDIAN_ES_PROFILE    provisioning profile granting the extension endpoint-security.client
 *   GUARDIAN_APP_PROFILE   provisioning profile granting the app system-extension.install
 * Both entitlements are restricted: without the profiles the build carries the extension but
 * macOS will not load it, and the app reports FSEvents detection.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'
import { GUARDIAN_VERSION } from '../packages/core/src/version'
import { bundleBuildNumber, codesignPlan, DESKTOP_BUILD_ENV, type DesktopBuild, endpointSecurityEntitlements, nestedCode, plistXml, systemExtensionInfoPlist, systemExtensionLayout } from '../app/Desktop/bundle'
import { buildEntry, hostTarget, NO_ENGINE_WARNING, nativeEngine, outputDir } from './native-engine'

if (process.platform !== 'darwin') {
  console.error('Guardian.app can only be built on macOS.')
  process.exit(1)
}

const root = path.resolve(import.meta.dir, '..')
const outDir = outputDir(process.argv.slice(2), path.join(root, 'storage', 'framework', 'desktop', 'macos'))
const appDir = path.join(outDir, 'Guardian.app')
const contentsDir = path.join(appDir, 'Contents')

// The build number both Info.plists carry; see bundleBuildNumber for why each build needs a new one.
const commitCount = Number(Bun.spawnSync(['git', 'rev-list', '--count', 'HEAD'], { cwd: root }).stdout.toString().trim()) || undefined
const GUARDIAN_BUILD = bundleBuildNumber(process.env.GUARDIAN_BUILD, commitCount, GUARDIAN_VERSION)
console.log(`Guardian ${GUARDIAN_VERSION} (build ${GUARDIAN_BUILD})`)

const engine = nativeEngine(hostTarget())
if (!engine)
  console.warn(NO_ENGINE_WARNING)
const agentEntry = path.join(root, 'app', 'Desktop', 'Agent.ts')
const desktopBuild: DesktopBuild = {
  buildNumber: GUARDIAN_BUILD,
  output: outDir,
  engine: engine
    ? { entry: buildEntry(engine, path.join(outDir, '.entry'), 'guardian-agent', { program: agentEntry, embedLibrary: false }), library: engine.library }
    : undefined,
}

const identity = process.env.GUARDIAN_SIGNING_IDENTITY?.trim()
const app = Bun.spawnSync([path.join(root, 'buddy'), 'build:desktop'], {
  cwd: root,
  env: {
    ...process.env,
    [DESKTOP_BUILD_ENV]: JSON.stringify(desktopBuild),
    // Signed again below, with Guardian's own entitlements.
    ...(identity ? { DESKTOP_SIGNING_IDENTITY: '-' } : {}),
  },
  stdout: 'inherit',
  stderr: 'inherit',
})
if (app.exitCode !== 0) {
  console.error('The framework did not build Guardian.app.')
  process.exit(app.exitCode ?? 1)
}

// Endpoint Security system extension and its activation library (P11.09). The framework makes the
// app from nothing on each build, so none is left from an earlier one.
const esLayout = systemExtensionLayout(appDir)
const entitlementsDir = path.join(outDir, 'entitlements')
// Guardian's own entitlements keep library validation on, which needs a real identity: an ad hoc
// signature has no team for the libraries to share. The framework's development ones turn it off.
let appEntitlements = identity
  ? path.join(root, 'app', 'Desktop', 'Entitlements.plist')
  : path.join(outDir, 'Guardian.entitlements')
let extensionEntitlements: string | null = null

const esHelper = process.env.GUARDIAN_ES_HELPER?.trim()
if (esHelper) {
  if (!fs.existsSync(esHelper)) {
    console.error(`GUARDIAN_ES_HELPER does not exist: ${esHelper}`)
    process.exit(1)
  }
  console.log('Embedding the Endpoint Security system extension...')
  fs.mkdirSync(path.dirname(esLayout.executable), { recursive: true })
  fs.copyFileSync(esHelper, esLayout.executable)
  fs.chmodSync(esLayout.executable, 0o755)
  fs.writeFileSync(esLayout.infoPlist, plistXml(systemExtensionInfoPlist(GUARDIAN_VERSION, GUARDIAN_BUILD)))
  const esDatabase = process.env.GUARDIAN_ES_DATABASE?.trim()
  if (esDatabase) {
    fs.mkdirSync(path.dirname(esLayout.database), { recursive: true })
    fs.copyFileSync(esDatabase, esLayout.database)
  }

  fs.mkdirSync(path.dirname(esLayout.activationLibrary), { recursive: true })
  const tool = Bun.spawnSync([
    'clang', '-fobjc-arc', '-O2', '-mmacosx-version-min=13.0', '-dynamiclib',
    '-install_name', '@rpath/libguardian-sysext.dylib',
    '-framework', 'Foundation', '-framework', 'SystemExtensions',
    '-o', esLayout.activationLibrary,
    path.join(root, 'app', 'Desktop', 'native', 'guardian-sysext.m'),
  ], { stdout: 'inherit', stderr: 'inherit' })
  if (tool.exitCode !== 0) {
    console.error('Failed to build libguardian-sysext.')
    process.exit(tool.exitCode ?? 1)
  }

  const teamId = process.env.GUARDIAN_TEAM_ID?.trim()
  const esProfile = process.env.GUARDIAN_ES_PROFILE?.trim()
  const appProfile = process.env.GUARDIAN_APP_PROFILE?.trim()
  fs.mkdirSync(entitlementsDir, { recursive: true })
  extensionEntitlements = path.join(entitlementsDir, 'endpoint-security.plist')
  if (identity && teamId && esProfile && appProfile) {
    const ents = endpointSecurityEntitlements(teamId)
    fs.copyFileSync(esProfile, esLayout.profile)
    fs.copyFileSync(appProfile, path.join(contentsDir, 'embedded.provisionprofile'))
    fs.writeFileSync(extensionEntitlements, plistXml(ents.extension))
    const baseJson = Bun.spawnSync(['plutil', '-convert', 'json', '-o', '-', appEntitlements], { stdout: 'pipe' })
    const base = JSON.parse(baseJson.stdout.toString()) as Record<string, string | boolean>
    appEntitlements = path.join(entitlementsDir, 'app.plist')
    fs.writeFileSync(appEntitlements, plistXml({ ...base, ...ents.installer }))
  }
  else {
    fs.writeFileSync(extensionEntitlements, plistXml({ 'com.apple.developer.endpoint-security.client': true }))
    console.warn('Embedding the extension without GUARDIAN_SIGNING_IDENTITY, GUARDIAN_TEAM_ID, GUARDIAN_ES_PROFILE and GUARDIAN_APP_PROFILE: macOS will not load it until Apple grants the entitlements.')
  }
}

// Without an identity the framework's signature stands, unless the extension above changed what it
// covers: then the app is signed again, ad hoc.
if (identity || extensionEntitlements) {
  console.log(identity ? `Signing ${appDir} with identity ${identity}...` : `Signing ${appDir} ad hoc...`)
  const plan = codesignPlan({
    appDir,
    identity: identity || '-',
    appEntitlements,
    extension: extensionEntitlements ? { bundle: esLayout.bundle, entitlements: extensionEntitlements } : undefined,
    nested: nestedCode(appDir, 'Guardian'),
  })
  for (const argv of [...plan, ['codesign', '--verify', '--deep', '--strict', '--verbose=2', appDir]]) {
    const sign = Bun.spawnSync(argv, { stdout: 'inherit', stderr: 'inherit' })
    if (sign.exitCode !== 0) {
      console.error(`${argv[1] === '--verify' ? 'codesign --verify' : 'codesign'} failed: ${argv.at(-1)}`)
      process.exit(sign.exitCode ?? 1)
    }
  }
}
if (!identity)
  console.log('Built for this Mac only (set GUARDIAN_SIGNING_IDENTITY to a Developer ID SHA-1 to sign for others).')

// sysextd refuses an un-notarized Developer ID extension ("Error checking with notarization
// daemon"), so a build meant to load blocking mode is notarized and stapled here. The profile is
// one saved with `xcrun notarytool store-credentials <name>`; credentials never pass through env.
const notaryProfile = process.env.GUARDIAN_NOTARY_PROFILE?.trim()
if (notaryProfile && identity) {
  const zipPath = path.join(path.dirname(appDir), 'Guardian-notarize.zip')
  fs.rmSync(zipPath, { force: true })
  const steps: string[][] = [
    ['ditto', '-c', '-k', '--keepParent', appDir, zipPath],
    ['xcrun', 'notarytool', 'submit', zipPath, '--keychain-profile', notaryProfile, '--wait'],
    ['xcrun', 'stapler', 'staple', appDir],
    ['spctl', '--assess', '--type', 'execute', '-vv', appDir],
  ]
  console.log(`Notarizing ${appDir} with keychain profile ${notaryProfile}...`)
  for (const argv of steps) {
    const step = Bun.spawnSync(argv, { stdout: 'inherit', stderr: 'inherit' })
    if (step.exitCode !== 0) {
      console.error(`${argv.slice(0, 2).join(' ')} failed`)
      process.exit(step.exitCode ?? 1)
    }
  }
  fs.rmSync(zipPath, { force: true })
}
else if (identity) {
  console.log('Skipping notarization (set GUARDIAN_NOTARY_PROFILE to a notarytool keychain profile). macOS will not load the Endpoint Security extension until the app is notarized.')
}

console.log(`Built ${appDir}`)
