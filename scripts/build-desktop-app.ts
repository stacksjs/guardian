#!/usr/bin/env bun
/**
 * Build Guardian's macOS `.app` bundle layout with compiled launcher/agent and entitlements (P11.01),
 * in `storage/framework/desktop/macos` or the folder `--out-dir <dir>` names.
 *
 * Reminder: no public release or 1.0 of the desktop app without maintainer approval.
 * Signing uses the Developer ID SHA-1 hash from `GUARDIAN_SIGNING_IDENTITY` when set.
 *
 * `GUARDIAN_ZAV_REPO` names the zig-anti-virus checkout whose engine the app scans with: its module
 * is compiled in, and its library is shipped in Contents/Frameworks and signed with the app. See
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
import { bundleBuildNumber, bundleLayout, codesignPlan, endpointSecurityEntitlements, engineLibraryName, nestedCode, plistXml, systemExtensionInfoPlist, systemExtensionLayout } from '../app/Desktop/bundle'
import { buildEntry, hostTarget, NO_ENGINE_WARNING, nativeEngine, outputDir } from './native-engine'

const root = path.resolve(import.meta.dir, '..')
const outDir = outputDir(process.argv.slice(2), path.join(root, 'storage', 'framework', 'desktop', 'macos'))
const appDir = path.join(outDir, 'Guardian.app')
const contentsDir = path.join(appDir, 'Contents')
const macosDir = path.join(contentsDir, 'MacOS')
const resourcesDir = path.join(contentsDir, 'Resources')

fs.mkdirSync(macosDir, { recursive: true })
fs.mkdirSync(resourcesDir, { recursive: true })

const launcherEntry = path.join(root, 'app', 'Desktop', 'launcher.ts')
const outBinary = path.join(macosDir, 'Guardian')

// The library goes in before the signing below, which covers every library in the bundle. One left
// by an earlier build is removed first, so a build without the engine never ships a stale one.
const engine = nativeEngine(hostTarget())
const engineLibrary = path.join(bundleLayout(outBinary, 'darwin').engineLibDir, engineLibraryName('darwin'))
fs.rmSync(engineLibrary, { force: true })
if (engine) {
  fs.mkdirSync(path.dirname(engineLibrary), { recursive: true })
  fs.copyFileSync(engine.library, engineLibrary)
  fs.chmodSync(engineLibrary, 0o755)
}
else {
  console.warn(NO_ENGINE_WARNING)
}
const program = buildEntry(engine, path.join(outDir, '.entry'), 'guardian-app', { program: launcherEntry, start: 'main', embedLibrary: false })

console.log('Compiling Guardian desktop launcher + bundled agent...')
const compile = Bun.spawnSync(['bun', 'build', '--compile', '--no-compile-autoload-bunfig', '--no-compile-autoload-dotenv', '--outfile', outBinary, program], {
  cwd: root,
  stdout: 'inherit',
  stderr: 'inherit',
})
if (compile.exitCode !== 0) {
  console.error('Failed to compile Guardian desktop binary.')
  process.exit(compile.exitCode ?? 1)
}
fs.chmodSync(outBinary, 0o755)

// The build number both Info.plists carry; see bundleBuildNumber for why each build needs a new one.
const commitCount = Number(Bun.spawnSync(['git', 'rev-list', '--count', 'HEAD'], { cwd: root }).stdout.toString().trim()) || undefined
const GUARDIAN_BUILD = bundleBuildNumber(process.env.GUARDIAN_BUILD, commitCount, GUARDIAN_VERSION)
console.log(`Guardian ${GUARDIAN_VERSION} (build ${GUARDIAN_BUILD})`)

// No LSUIElement: Guardian opens a main window, so it has a Dock icon and an app menu like any app
// with one, and the menu bar item is there besides.
// Generate Contents/Info.plist from app/Desktop/Info.plist.json and Guardian's version
const plistBase = JSON.parse(fs.readFileSync(path.join(root, 'app', 'Desktop', 'Info.plist.json'), 'utf8')) as Record<string, unknown>
const plistData = {
  CFBundleName: 'Guardian',
  CFBundleDisplayName: 'Guardian',
  CFBundleIdentifier: 'com.stacksjs.guardian',
  CFBundleExecutable: 'Guardian',
  CFBundlePackageType: 'APPL',
  CFBundleShortVersionString: GUARDIAN_VERSION,
  CFBundleVersion: GUARDIAN_BUILD,
  NSHighResolutionCapable: true,
  ...plistBase,
}
const plistJsonPath = path.join(contentsDir, 'Info.plist.json')
const plistPath = path.join(contentsDir, 'Info.plist')
fs.writeFileSync(plistJsonPath, JSON.stringify(plistData, null, 2))
if (process.platform === 'darwin') {
  const plutil = Bun.spawnSync(['plutil', '-convert', 'xml1', plistJsonPath, '-o', plistPath], {
    stdout: 'inherit',
    stderr: 'inherit',
  })
  fs.rmSync(plistJsonPath, { force: true })
  if (plutil.exitCode !== 0) {
    console.error('Failed to generate Info.plist via plutil.')
    process.exit(plutil.exitCode ?? 1)
  }
}

// Copy PrivacyInfo.xcprivacy into Contents/Resources
fs.copyFileSync(
  path.join(root, 'app', 'Desktop', 'PrivacyInfo.xcprivacy'),
  path.join(resourcesDir, 'PrivacyInfo.xcprivacy'),
)

// Endpoint Security system extension and its activation library (P11.09).
const esLayout = systemExtensionLayout(appDir)
fs.rmSync(esLayout.bundle, { recursive: true, force: true })
fs.rmSync(esLayout.activationLibrary, { force: true })
fs.rmSync(path.join(contentsDir, 'MacOS', 'guardian-sysext'), { force: true })
fs.rmSync(path.join(contentsDir, 'embedded.provisionprofile'), { force: true })
const entitlementsDir = path.join(outDir, 'entitlements')
let appEntitlements = path.join(root, 'app', 'Desktop', 'Entitlements.plist')
let extensionEntitlements: string | null = null

const esHelper = process.env.GUARDIAN_ES_HELPER?.trim()
if (esHelper) {
  if (process.platform !== 'darwin') {
    console.error('The Endpoint Security extension can only be embedded on macOS.')
    process.exit(1)
  }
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
  if (teamId && esProfile && appProfile) {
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
    console.warn('Embedding the extension without GUARDIAN_TEAM_ID, GUARDIAN_ES_PROFILE and GUARDIAN_APP_PROFILE: macOS will not load it until Apple grants the entitlements.')
  }
}

const identity = process.env.GUARDIAN_SIGNING_IDENTITY?.trim()
if (identity && process.platform === 'darwin') {
  console.log(`Signing ${appDir} with identity ${identity}...`)
  const plan = codesignPlan({
    appDir,
    identity,
    appEntitlements,
    extension: extensionEntitlements ? { bundle: esLayout.bundle, entitlements: extensionEntitlements } : undefined,
    nested: nestedCode(appDir, path.basename(outBinary)),
  })
  for (const argv of [...plan, ['codesign', '--verify', '--deep', '--strict', '--verbose=2', appDir]]) {
    const sign = Bun.spawnSync(argv, { stdout: 'inherit', stderr: 'inherit' })
    if (sign.exitCode !== 0) {
      console.error(`${argv[1] === '--verify' ? 'codesign --verify' : 'codesign'} failed: ${argv.at(-1)}`)
      process.exit(sign.exitCode ?? 1)
    }
  }
}
else {
  console.log('Skipping codesign (set GUARDIAN_SIGNING_IDENTITY to a Developer ID SHA-1 to sign).')
}

// sysextd refuses an un-notarized Developer ID extension ("Error checking with notarization
// daemon"), so a build meant to load blocking mode is notarized and stapled here. The profile is
// one saved with `xcrun notarytool store-credentials <name>`; credentials never pass through env.
const notaryProfile = process.env.GUARDIAN_NOTARY_PROFILE?.trim()
if (notaryProfile && identity && process.platform === 'darwin') {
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
else if (identity && process.platform === 'darwin') {
  console.log('Skipping notarization (set GUARDIAN_NOTARY_PROFILE to a notarytool keychain profile). macOS will not load the Endpoint Security extension until the app is notarized.')
}

console.log(`Built ${appDir}`)
