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
