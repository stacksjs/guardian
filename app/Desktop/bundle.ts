/**
 * Pure bundle layout, data directory resolution, runtime flag probing, and Craft window argument
 * helpers for Guardian's desktop app (P11.01), modelled on SystemCleaner's `app/Desktop/bundle.ts`.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'

export type DesktopPlatform = 'darwin' | 'win32' | 'linux'

export interface BundleLayout {
  craftBinary: string
  webRoot: string
  migrationsDir: string
  engineLibDir: string
}

export function bundleLayout(execPath: string, platform: DesktopPlatform): BundleLayout {
  const p = platform === 'win32' ? path.win32 : path.posix
  const execDir = p.dirname(execPath)

  if (platform === 'darwin') {
    const contents = p.dirname(execDir)
    return {
      craftBinary: p.join(execDir, 'craft-runtime'),
      webRoot: p.join(contents, 'Resources', 'web'),
      migrationsDir: p.join(contents, 'Resources', 'migrations'),
      engineLibDir: p.join(contents, 'Frameworks'),
    }
  }

  return {
    craftBinary: p.join(execDir, platform === 'win32' ? 'craft-runtime.exe' : 'craft-runtime'),
    webRoot: p.join(execDir, 'resources', 'web'),
    migrationsDir: p.join(execDir, 'resources', 'migrations'),
    engineLibDir: p.join(execDir, 'lib'),
  }
}

/** File name of the zav engine library inside `engineLibDir`. */
export function engineLibraryName(platform: DesktopPlatform): string {
  return platform === 'darwin' ? 'libzav.dylib' : platform === 'win32' ? 'zav.dll' : 'libzav.so'
}

/**
 * The bundled agent's environment: the engine library is the one shipped in the bundle, signed
 * with the app, or none. An inherited ZAV_LIB_PATH or GUARDIAN_ZAV_FFI_MODULE would otherwise
 * load code chosen by whoever started the app into a process holding Full Disk Access.
 */
export function agentEngineEnv(
  env: Record<string, string | undefined>,
  layout: BundleLayout,
  platform: DesktopPlatform,
  exists: (file: string) => boolean = fs.existsSync,
): Record<string, string | undefined> {
  const { ZAV_LIB_PATH: _lib, GUARDIAN_ZAV_FFI_MODULE: _module, ...rest } = env
  const bundled = (platform === 'win32' ? path.win32 : path.posix).join(layout.engineLibDir, engineLibraryName(platform))
  return exists(bundled) ? { ...rest, ZAV_LIB_PATH: bundled } : rest
}

export function dataDir(
  platform: DesktopPlatform,
  appName: string,
  home: string,
  env: Record<string, string | undefined> = {},
): string {
  if (platform === 'darwin')
    return path.posix.join(home, 'Library', 'Application Support', appName)
  if (platform === 'win32')
    return path.win32.join(env.LOCALAPPDATA || path.win32.join(home, 'AppData', 'Local'), appName)
  return path.posix.join(env.XDG_DATA_HOME || path.posix.join(home, '.local', 'share'), appName)
}

const PROBE_CHUNK = 1024 * 1024

/** Probe a Craft binary for a CLI flag without executing it. */
export function runtimeSupports(binaryPath: string, flag: string): boolean {
  const needle = Buffer.from(flag, 'utf8')
  let fd: number
  try {
    fd = fs.openSync(binaryPath, 'r')
  }
  catch {
    return false
  }
  try {
    const overlap = needle.length - 1
    const buffer = Buffer.alloc(PROBE_CHUNK + overlap)
    let carried = 0
    let position = 0
    while (true) {
      const read = fs.readSync(fd, buffer, carried, PROBE_CHUNK, position)
      if (read === 0)
        return false
      const filled = carried + read
      if (buffer.subarray(0, filled).includes(needle))
        return true
      carried = Math.min(overlap, filled)
      buffer.copy(buffer, 0, filled - carried, filled)
      position += read
    }
  }
  catch {
    return false
  }
  finally {
    try {
      fs.closeSync(fd)
    }
    catch {
      // ignore close errors
    }
  }
}

export interface WindowArgsOptions {
  url: string
  trayUrl: string
  title: string
  width: number
  height: number
  supportsSystemTray?: boolean
  supportsTrayPopover?: boolean
  trayIconPath?: string
}

/** Build the Craft runtime argv for Guardian's main window and menu bar tray popover. */
export function windowArgs(options: WindowArgsOptions): string[] {
  const args = [
    '--url',
    options.url,
    '--title',
    options.title,
    '--width',
    String(options.width),
    '--height',
    String(options.height),
  ]
  if (options.supportsSystemTray) {
    args.push('--system-tray')
    if (options.trayIconPath)
      args.push('--tray-icon', options.trayIconPath)
  }
  if (options.supportsTrayPopover) {
    args.push('--tray-popover', options.trayUrl)
  }
  return args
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

/** Info.plist of the extension; the same keys as zig-anti-virus packaging/macos/endpoint-security. */
export function systemExtensionInfoPlist(version: string): Record<string, string> {
  return {
    CFBundleDevelopmentRegion: 'en',
    CFBundleExecutable: 'zav-es-helper',
    CFBundleIdentifier: ES_EXTENSION_BUNDLE_ID,
    CFBundleInfoDictionaryVersion: '6.0',
    CFBundleName: 'Guardian Endpoint Security Extension',
    CFBundlePackageType: 'SYSX',
    CFBundleShortVersionString: version,
    CFBundleVersion: version,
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
  activationLibrary?: string
}

/**
 * Ordered codesign invocations. `--deep` signs every nested item with the app's entitlements, so
 * the extension is re-signed with its own and the activation library with none afterwards, and
 * the app is sealed again without `--deep` so its signature covers their final signatures.
 */
export function codesignPlan(options: CodesignPlanOptions): string[][] {
  const base = ['codesign', '--force', '--options', 'runtime', '--timestamp']
  const plan = [[...base, '--deep', '--entitlements', options.appEntitlements, '--sign', options.identity, options.appDir]]
  if (options.extension)
    plan.push([...base, '--entitlements', options.extension.entitlements, '--sign', options.identity, options.extension.bundle])
  if (options.activationLibrary)
    plan.push([...base, '--sign', options.identity, options.activationLibrary])
  if (options.extension || options.activationLibrary)
    plan.push([...base, '--entitlements', options.appEntitlements, '--sign', options.identity, options.appDir])
  return plan
}
