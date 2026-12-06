/**
 * Idempotent daemon service installer for macOS (launchd LaunchAgent) and Linux (systemd unit).
 */
import * as fs from 'node:fs'
import * as os from 'node:os'
import * as path from 'node:path'

export type ServicePlatform = 'darwin' | 'linux'

export interface ServiceInstallOptions {
  platform?: ServicePlatform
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

export function renderLaunchdPlist(options: { label: string, binaryPath: string, dataDir: string }): string {
  const logOut = path.join(options.dataDir, 'daemon.out.log')
  const logErr = path.join(options.dataDir, 'daemon.err.log')
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${options.label}</string>
  <key>ProgramArguments</key>
  <array>
    <string>${options.binaryPath}</string>
    <string>daemon</string>
    <string>start</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>${logOut}</string>
  <key>StandardErrorPath</key>
  <string>${logErr}</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>GUARDIAN_DATA_DIR</key>
    <string>${options.dataDir}</string>
  </dict>
</dict>
</plist>
`
}

export function renderSystemdUnit(options: { binaryPath: string, dataDir: string }): string {
  return `[Unit]
Description=Guardian Malware and Host Protection Daemon
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${options.binaryPath} daemon start
Restart=on-failure
RestartSec=5
Environment=GUARDIAN_DATA_DIR=${options.dataDir}
MemoryMax=128M
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=${options.dataDir}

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
  const binaryPath = options.binaryPath ?? process.execPath
  const dataDir = options.dataDir ?? path.join(os.homedir(), '.guardian')
  const serviceDir = options.serviceDir ?? defaultServiceDir(platform)

  const fileName = platform === 'darwin' ? `${label}.plist` : 'guardian-daemon.service'
  const servicePath = path.join(serviceDir, fileName)
  const content = platform === 'darwin'
    ? renderLaunchdPlist({ label, binaryPath, dataDir })
    : renderSystemdUnit({ binaryPath, dataDir })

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
