/**
 * Idempotent daemon service installer for macOS (launchd LaunchAgent) and Linux (systemd unit).
 *
 * Writing the file is half of installing a service: launchd and systemd run nothing until it is
 * loaded. `activateDaemonService` loads and starts it, and `deactivateDaemonService` stops and
 * unloads it before the file goes, so neither leaves a service running that no file describes.
 */
import { spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { isCompiledExecutable } from '@guardian/core'

export type ServicePlatform = 'darwin' | 'linux'

export interface ServiceInstallOptions {
  platform?: ServicePlatform
  /**
   * The command that runs the CLI, before its arguments. Defaults to the `guardian` executable
   * this is, or Bun and the package's own `guardian` script when running from source.
   */
  command?: string[]
  /** Shorthand for `command: [binaryPath]`. */
  binaryPath?: string
  dataDir?: string
  /** The engine the service scans with, as `daemon start` takes it: `--db` or `--socket`. */
  engineArgs?: string[]
  serviceDir?: string
  label?: string
}

export interface ServiceInstallResult {
  platform: ServicePlatform
  servicePath: string
  label: string
  changed: boolean
  content: string
}

/** The systemd unit's name, as `systemctl` takes it. */
export const SYSTEMD_UNIT = 'guardian-daemon.service'
export const DEFAULT_SERVICE_LABEL = 'com.stacksjs.guardian.daemon'

/**
 * The systemd memory ceiling. The daemon is a Bun process of about 150 MB at rest, and a scan holds
 * the file it scans in memory, up to the policy's 100 MB limit: scanning one such file peaks near
 * 260 MB. The ceiling leaves room for a signature database loaded in-process besides; past
 * MemoryHigh the kernel reclaims from the daemon before MemoryMax would kill it mid-scan.
 */
export const SYSTEMD_MEMORY_HIGH = '768M'
export const SYSTEMD_MEMORY_MAX = '1G'

/** The arguments the service runs: the daemon loop in the foreground, under the service manager. */
export const DAEMON_SERVICE_ARGS = ['daemon', 'start', '--foreground'] as const

/**
 * The command a service runs this CLI with. From source that is always the package's `guardian`
 * script, not the script now running: `buddy guardian:daemon install` runs inside buddy, whose
 * own `daemon` command is a different one.
 */
export function guardianCliCommand(): string[] {
  return isCompiledExecutable()
    ? [process.execPath]
    : [process.execPath, path.resolve(import.meta.dir, '../bin/guardian.ts')]
}

function xmlEscape(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

/** Quote one word of a systemd setting, escaping the `%` specifiers it would expand. */
function systemdQuote(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%')}"`
}

/** Quote one ExecStart= word: only there does systemd also expand `$NAME`, and `$$` mean `$`. */
function systemdQuoteCommand(value: string): string {
  return systemdQuote(value).replace(/\$/g, '$$$$')
}

export function renderLaunchdPlist(options: { label: string, command: string[], dataDir: string, engineArgs?: string[] }): string {
  const logOut = path.join(options.dataDir, 'daemon.out.log')
  const logErr = path.join(options.dataDir, 'daemon.err.log')
  const args = [...options.command, ...DAEMON_SERVICE_ARGS, ...(options.engineArgs ?? [])].map(a => `    <string>${xmlEscape(a)}</string>`).join('\n')
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${xmlEscape(options.label)}</string>
  <key>ProgramArguments</key>
  <array>
${args}
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${xmlEscape(logOut)}</string>
  <key>StandardErrorPath</key>
  <string>${xmlEscape(logErr)}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>GUARDIAN_DATA_DIR</key>
    <string>${xmlEscape(options.dataDir)}</string>
  </dict>
</dict>
</plist>
`
}

export function renderSystemdUnit(options: { command: string[], dataDir: string, engineArgs?: string[] }): string {
  const exec = [...options.command, ...DAEMON_SERVICE_ARGS, ...(options.engineArgs ?? [])].map(systemdQuoteCommand).join(' ')
  return `[Unit]
Description=Guardian Malware and Host Protection Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${exec}
Restart=on-failure
RestartSec=5
Environment=${systemdQuote(`GUARDIAN_DATA_DIR=${options.dataDir}`)}
MemoryHigh=${SYSTEMD_MEMORY_HIGH}
MemoryMax=${SYSTEMD_MEMORY_MAX}
NoNewPrivileges=true
# full, not strict: a restore puts a file back where it was quarantined from, anywhere outside
# /usr, /boot and /etc, which stay read-only.
ProtectSystem=full
ReadWritePaths=${systemdQuote(options.dataDir)}

[Install]
WantedBy=multi-user.target
`
}

export function defaultServiceDir(platform: ServicePlatform, homeDir = os.homedir()): string {
  if (platform === 'darwin')
    return path.join(homeDir, 'Library', 'LaunchAgents')
  return '/etc/systemd/system'
}

/** Install or update the launchd plist or systemd unit idempotently. */
export function installDaemonService(options: ServiceInstallOptions = {}): ServiceInstallResult {
  const platform: ServicePlatform = options.platform ?? (process.platform === 'darwin' ? 'darwin' : 'linux')
  const label = options.label ?? DEFAULT_SERVICE_LABEL
  const command = options.command ?? (options.binaryPath ? [options.binaryPath] : guardianCliCommand())
  const dataDir = options.dataDir ?? path.join(os.homedir(), '.guardian')
  const serviceDir = options.serviceDir ?? defaultServiceDir(platform)

  const fileName = platform === 'darwin' ? `${label}.plist` : SYSTEMD_UNIT
  const servicePath = path.join(serviceDir, fileName)
  const content = platform === 'darwin'
    ? renderLaunchdPlist({ label, command, dataDir, engineArgs: options.engineArgs })
    : renderSystemdUnit({ command, dataDir, engineArgs: options.engineArgs })

  fs.mkdirSync(serviceDir, { recursive: true })
  const existing = fs.existsSync(servicePath) ? fs.readFileSync(servicePath, 'utf8') : null
  if (existing === content)
    return { platform, servicePath, label, changed: false, content }

  const tmp = `${servicePath}.${process.pid}.tmp`
  fs.writeFileSync(tmp, content, { mode: 0o644 })
  fs.renameSync(tmp, servicePath)
  return { platform, servicePath, label, changed: true, content }
}

/** Runs a service manager command; tests replace it. */
export type ServiceCommandRunner = (argv: string[]) => { status: number | null, output: string }

export const runServiceCommand: ServiceCommandRunner = (argv) => {
  const run = spawnSync(argv[0]!, argv.slice(1), { encoding: 'utf8', timeout: 60_000 })
  return { status: run.status, output: `${run.stdout ?? ''}${run.stderr ?? ''}${run.error ? run.error.message : ''}`.trim() }
}

export interface ServiceActivation {
  /** The commands run, in order. */
  commands: string[][]
  ok: boolean
  /** The failing command and what it printed, when one failed. */
  error?: string
}

function runAll(steps: string[][], run: ServiceCommandRunner): ServiceActivation {
  const commands: string[][] = []
  for (const step of steps) {
    commands.push(step)
    const result = run(step)
    if (result.status !== 0)
      return { commands, ok: false, error: `\`${step.join(' ')}\` failed${result.output ? `: ${result.output}` : ''}` }
  }
  return { commands, ok: true }
}

function launchdTarget(label: string, uid: number): { domain: string, target: string } {
  const domain = `gui/${uid}`
  return { domain, target: `${domain}/${label}` }
}

/**
 * Load and start the service just installed: `launchctl bootstrap` into the user's GUI domain, or
 * `systemctl enable` and start. A service already loaded is reloaded only when its file changed,
 * so the running daemon picks up the new file and an unchanged install is left alone.
 */
export function activateDaemonService(
  installed: ServiceInstallResult,
  options: { run?: ServiceCommandRunner, uid?: number } = {},
): ServiceActivation {
  const run = options.run ?? runServiceCommand
  if (installed.platform === 'darwin') {
    const { domain, target } = launchdTarget(installed.label, options.uid ?? process.getuid?.() ?? 0)
    const loaded = run(['launchctl', 'print', target]).status === 0
    if (loaded && !installed.changed)
      return { commands: [], ok: true }
    return runAll([...(loaded ? [['launchctl', 'bootout', target]] : []), ['launchctl', 'bootstrap', domain, installed.servicePath]], run)
  }
  return runAll(installed.changed
    ? [['systemctl', 'daemon-reload'], ['systemctl', 'enable', SYSTEMD_UNIT], ['systemctl', 'restart', SYSTEMD_UNIT]]
    : [['systemctl', 'enable', '--now', SYSTEMD_UNIT]], run)
}

/** Stop and unload the service, before its file is removed. A service not loaded is left as it is. */
export function deactivateDaemonService(
  options: { platform?: ServicePlatform, label?: string, run?: ServiceCommandRunner, uid?: number } = {},
): ServiceActivation {
  const run = options.run ?? runServiceCommand
  const platform: ServicePlatform = options.platform ?? (process.platform === 'darwin' ? 'darwin' : 'linux')
  if (platform === 'darwin') {
    const { target } = launchdTarget(options.label ?? DEFAULT_SERVICE_LABEL, options.uid ?? process.getuid?.() ?? 0)
    if (run(['launchctl', 'print', target]).status !== 0)
      return { commands: [], ok: true }
    return runAll([['launchctl', 'bootout', target]], run)
  }
  if (run(['systemctl', 'cat', SYSTEMD_UNIT]).status !== 0)
    return { commands: [], ok: true }
  return runAll([['systemctl', 'disable', '--now', SYSTEMD_UNIT]], run)
}

/** Remove an installed launchd plist or systemd unit idempotently. */
export function uninstallDaemonService(options: ServiceInstallOptions = {}): { servicePath: string, removed: boolean } {
  const platform: ServicePlatform = options.platform ?? (process.platform === 'darwin' ? 'darwin' : 'linux')
  const label = options.label ?? DEFAULT_SERVICE_LABEL
  const serviceDir = options.serviceDir ?? defaultServiceDir(platform)
  const fileName = platform === 'darwin' ? `${label}.plist` : SYSTEMD_UNIT
  const servicePath = path.join(serviceDir, fileName)
  if (!fs.existsSync(servicePath))
    return { servicePath, removed: false }
  fs.unlinkSync(servicePath)
  return { servicePath, removed: true }
}
