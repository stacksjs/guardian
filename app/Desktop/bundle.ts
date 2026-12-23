/**
 * What goes into Guardian.app besides what the framework's build puts there (P11.01): the engine,
 * the Endpoint Security extension, and the signatures over both.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'

/** The engine library's name among the app's resources (`desktopResource`). */
export const ENGINE_RESOURCE = 'libzav.dylib'

/** How `scripts/build-desktop-app.ts` hands `config/desktop.ts` the values below, as JSON. */
export const DESKTOP_BUILD_ENV = 'GUARDIAN_DESKTOP_BUILD'

export interface DesktopBuild {
  /** `CFBundleVersion`; see `bundleBuildNumber`. */
  buildNumber: string
  /** The folder the app is built in. */
  output: string
  /** The agent's entry point with the engine registered, and the engine's library. */
  engine?: { entry: string, library: string }
}

/**
 * The environment the installed app's engine is loaded in: the library shipped in the bundle,
 * signed with the app, or none. An inherited ZAV_LIB_PATH or GUARDIAN_ZAV_FFI_MODULE would
 * otherwise load code chosen by whoever started the app into a process holding Full Disk Access.
 */
export function useBundledEngine(env: Record<string, string | undefined>, library: string | undefined): void {
  delete env.GUARDIAN_ZAV_FFI_MODULE
  delete env.ZAV_LIB_PATH
  if (library)
    env.ZAV_LIB_PATH = library
}

/** Where zav's own tools and the Endpoint Security extension keep the signature database. */
export const SYSTEM_DATABASE = '/Library/Application Support/Guardian/zav/guardian.zavdb'

/**
 * Where the app looks for its signature database, in order. The system's folder comes first: only
 * an administrator can write there. `GUARDIAN_ZAV_DB` overrides both, but an app opened from
 * Finder has no such variable.
 */
export function databaseLocations(dataDir: string): string[] {
  return [SYSTEM_DATABASE, path.join(dataDir, 'zav', 'guardian.zavdb')]
}

/** macOS System Settings URL opening Full Disk Access for Guardian's first-run onboarding. */
export const FULL_DISK_ACCESS_SETTINGS_URL = 'x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles'

/** Bundle id of the Endpoint Security system extension, prefixed by the app's own id. */
export const ES_EXTENSION_BUNDLE_ID = 'com.stacksjs.guardian.endpoint-security'

export interface SystemExtensionLayout {
  bundle: string
  contents: string
  executable: string
  infoPlist: string
  database: string
  profile: string
  activationLibrary: string
}

/** Where the Endpoint Security extension and its activation library go inside Guardian.app (P11.09). */
export function systemExtensionLayout(appDir: string): SystemExtensionLayout {
  const p = path.posix
  const bundle = p.join(appDir, 'Contents', 'Library', 'SystemExtensions', `${ES_EXTENSION_BUNDLE_ID}.systemextension`)
  const contents = p.join(bundle, 'Contents')
  return {
    bundle,
    contents,
    executable: p.join(contents, 'MacOS', 'zav-es-helper'),
    infoPlist: p.join(contents, 'Info.plist'),
    database: p.join(contents, 'Resources', 'guardian.zavdb'),
    profile: p.join(contents, 'embedded.provisionprofile'),
    activationLibrary: p.join(appDir, 'Contents', 'Frameworks', 'libguardian-sysext.dylib'),
  }
}

/**
 * The build number Guardian's bundles carry as `CFBundleVersion`. macOS replaces an installed
 * system extension only when its version changes, so every build needs a new one: `GUARDIAN_BUILD`
 * when set (a release pipeline's run number), else the commit count, which grows with each commit.
 * Rebuilding one commit twice needs `GUARDIAN_BUILD`. With neither, it is the version itself.
 */
export function bundleBuildNumber(override: string | undefined, commitCount: number | undefined, version: string): string {
  const explicit = override?.trim()
  if (explicit) {
    if (!/^\d+(?:\.\d+){0,2}$/.test(explicit))
      throw new Error(`GUARDIAN_BUILD must be up to three dot-separated numbers, not ${explicit}`)
    return explicit
  }
  if (commitCount !== undefined && Number.isInteger(commitCount) && commitCount > 0)
    return String(commitCount)
  return version
}

/** Info.plist of the extension; the same keys as zig-anti-virus packaging/macos/endpoint-security. */
export function systemExtensionInfoPlist(version: string, build: string = version): Record<string, string> {
  return {
    CFBundleDevelopmentRegion: 'en',
    CFBundleExecutable: 'zav-es-helper',
    CFBundleIdentifier: ES_EXTENSION_BUNDLE_ID,
    CFBundleInfoDictionaryVersion: '6.0',
    CFBundleName: 'Guardian Endpoint Security Extension',
    CFBundlePackageType: 'SYSX',
    CFBundleShortVersionString: version,
    CFBundleVersion: build,
    LSMinimumSystemVersion: '13.0',
    NSEndpointSecurityMachServiceName: `${ES_EXTENSION_BUNDLE_ID}.xpc`,
    NSSystemExtensionUsageDescription: 'Guardian uses Endpoint Security to block malicious executables before they run.',
  }
}

/** A plist document from a flat map of string and boolean values. */
export function plistXml(values: Record<string, string | boolean>): string {
  const esc = (v: string) => v.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
  const body = Object.entries(values)
    .map(([key, value]) => `\t<key>${esc(key)}</key>\n\t${typeof value === 'boolean' ? (value ? '<true/>' : '<false/>') : `<string>${esc(value)}</string>`}`)
    .join('\n')
  return `<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0">\n<dict>\n${body}\n</dict>\n</plist>\n`
}

/**
 * Entitlements for the extension, and the extra ones the app's main executable (which submits
 * the request through libguardian-sysext) needs to install it. Both are restricted: they only
 * load with a provisioning profile that grants them, so a build without the profiles must leave
 * them out.
 */
export function endpointSecurityEntitlements(teamId: string): { extension: Record<string, string | boolean>, installer: Record<string, string | boolean> } {
  return {
    extension: {
      'com.apple.developer.endpoint-security.client': true,
      'com.apple.application-identifier': `${teamId}.${ES_EXTENSION_BUNDLE_ID}`,
      'com.apple.developer.team-identifier': teamId,
    },
    installer: {
      'com.apple.developer.system-extension.install': true,
      'com.apple.application-identifier': `${teamId}.com.stacksjs.guardian`,
      'com.apple.developer.team-identifier': teamId,
    },
  }
}

export interface CodesignPlanOptions {
  appDir: string
  identity: string
  appEntitlements: string
  extension?: { bundle: string, entitlements: string }
  /** The other Mach-O files in the bundle, as `nestedCode` finds them. */
  nested?: readonly string[]
}

const MACH_O_MAGIC = new Set([0xFEEDFACE, 0xCEFAEDFE, 0xFEEDFACF, 0xCFFAEDFE, 0xCAFEBABE, 0xBEBAFECA])

function isMachO(file: string): boolean {
  let fd: number | undefined
  try {
    fd = fs.openSync(file, 'r')
    const head = Buffer.alloc(4)
    return fs.readSync(fd, head, 0, 4, 0) === 4 && MACH_O_MAGIC.has(head.readUInt32BE(0))
  }
  catch {
    return false
  }
  finally {
    if (fd !== undefined)
      fs.closeSync(fd)
  }
}

/**
 * Every Mach-O file in the bundle that its own signature must cover before the app's can: helper
 * executables beside the main one (the Craft window runtime) and libraries (the engine and the
 * extension's activation library), found by their magic number rather than by name, deepest
 * first. The main executable is signed through the bundle and the system extension as a bundle
 * of its own, so neither is listed.
 */
export function nestedCode(appDir: string, mainExecutable: string): string[] {
  const contents = path.join(appDir, 'Contents')
  const skip = new Set([path.join(contents, 'MacOS', mainExecutable), path.join(contents, 'Library', 'SystemExtensions'), path.join(contents, '_CodeSignature')])
  const found: string[] = []
  const walk = (dir: string): void => {
    let entries: fs.Dirent[]
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true })
    }
    catch {
      return
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name)
      if (skip.has(full))
        continue
      if (entry.isDirectory())
        walk(full)
      else if (entry.isFile() && isMachO(full))
        found.push(full)
    }
  }
  walk(contents)
  return found.sort((a, b) => b.split(path.sep).length - a.split(path.sep).length || a.localeCompare(b))
}

/**
 * Ordered codesign invocations, inside out: each nested library and helper executable with no
 * entitlements, then the system extension with its own, then the app with the app's. Apple
 * advises against `codesign --deep` for signing, which would give every nested item the app's
 * entitlements, the extension installer's among them. An ad hoc signature (`-`) has no timestamp.
 */
export function codesignPlan(options: CodesignPlanOptions): string[][] {
  const base = ['codesign', '--force', '--options', 'runtime', ...(options.identity === '-' ? [] : ['--timestamp'])]
  const plan = (options.nested ?? []).map(file => [...base, '--sign', options.identity, file])
  if (options.extension)
    plan.push([...base, '--entitlements', options.extension.entitlements, '--sign', options.identity, options.extension.bundle])
  plan.push([...base, '--entitlements', options.appEntitlements, '--sign', options.identity, options.appDir])
  return plan
}
