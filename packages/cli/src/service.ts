/**
 * Idempotent daemon service installer for macOS (launchd LaunchAgent) and Linux (systemd unit).
 */
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'
import process from 'node:process'
import { isCompiledExecutable } from '@guardian/core'

export type ServicePlatform = 'darwin' | 'linux'

export interface ServiceInstallOptions {
  platform?: ServicePlatform
  /**
   * The command that runs the CLI, before its arguments. Defaults to this process: the
   * `guardian` executable itself, or Bun and the script when running from source.
   */
  command?: string[]
  /** Shorthand for `command: [binaryPath]`. */
  binaryPath?: string
  dataDir?: string
  serviceDir?: string
  label?: string
}

export interface ServiceInstallResult {
  platform: ServicePlatform
  servicePath: string
  changed: boolean
  content: string
}

/** The arguments the service runs: the daemon loop in the foreground, under the service manager. */
export const DAEMON_SERVICE_ARGS = ['daemon', 'start', '--foreground'] as const

/** How this process was started, so the service runs the same CLI. */
export function currentCliCommand(): string[] {
  if (isCompiledExecutable() || !process.argv[1])
    return [process.execPath]
  return [process.execPath, path.resolve(process.argv[1])]
}

function xmlEscape(value: string): string {
  return value.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

/** Quote one systemd command-line or Environment= word, escaping what systemd would expand. */
function systemdQuote(value: string): string {
  return `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/%/g, '%%').replace(/\$/g, '$$$$')}"`
}

export function renderLaunchdPlist(options: { label: string, command: string[], dataDir: string }): string {
  const logOut = path.join(options.dataDir, 'daemon.out.log')
  const logErr = path.join(options.dataDir, 'daemon.err.log')
  const args = [...options.command, ...DAEMON_SERVICE_ARGS].map(a => `    <string>${xmlEscape(a)}</string>`).join('\n')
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

export function renderSystemdUnit(options: { command: string[], dataDir: string }): string {
  const exec = [...options.command, ...DAEMON_SERVICE_ARGS].map(systemdQuote).join(' ')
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
MemoryMax=128M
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
  const label = options.label ?? 'com.stacksjs.guardian.daemon'
  const command = options.command ?? (options.binaryPath ? [options.binaryPath] : currentCliCommand())
  const dataDir = options.dataDir ?? path.join(os.homedir(), '.guardian')
  const serviceDir = options.serviceDir ?? defaultServiceDir(platform)

  const fileName = platform === 'darwin' ? `${label}.plist` : 'guardian-daemon.service'
  const servicePath = path.join(serviceDir, fileName)
  const content = platform === 'darwin'
    ? renderLaunchdPlist({ label, command, dataDir })
    : renderSystemdUnit({ command, dataDir })

  fs.mkdirSync(serviceDir, { recursive: true })
  const existing = fs.existsSync(servicePath) ? fs.readFileSync(servicePath, 'utf8') : null
  if (existing === content)
    return { platform, servicePath, changed: false, content }

  const tmp = `${servicePath}.${process.pid}.tmp`
  fs.writeFileSync(tmp, content, { mode: 0o644 })
  fs.renameSync(tmp, servicePath)
  return { platform, servicePath, changed: true, content }
}

/** Remove an installed launchd plist or systemd unit idempotently. */
export function uninstallDaemonService(options: ServiceInstallOptions = {}): { servicePath: string, removed: boolean } {
  const platform: ServicePlatform = options.platform ?? (process.platform === 'darwin' ? 'darwin' : 'linux')
  const label = options.label ?? 'com.stacksjs.guardian.daemon'
  const serviceDir = options.serviceDir ?? defaultServiceDir(platform)
  const fileName = platform === 'darwin' ? `${label}.plist` : 'guardian-daemon.service'
  const servicePath = path.join(serviceDir, fileName)
  if (!fs.existsSync(servicePath))
    return { servicePath, removed: false }
  fs.unlinkSync(servicePath)
  return { servicePath, removed: true }
}
