/**
 * The scanning policy a host enforces, shared by the CLI and the daemon.
 *
 * - `policy.local.json` is the host's own policy. Guardian never writes it.
 * - `policy.json` is what `policy_sync` writes: the server's policy merged over the local one.
 *   The local exclusions and suppressions are kept; every other field follows the server.
 *
 * Until the first sync, the local policy applies on its own.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import { type GuardianPolicy, defaultPolicy, loadPolicyFromFile } from '@guardian/core'

export function hostPolicyFiles(dataDir: string): { synced: string, local: string } {
  return {
    synced: path.join(dataDir, 'policy.json'),
    local: path.join(dataDir, 'policy.local.json'),
  }
}

/** The host's own policy, or the defaults. Throws when the file exists but is not a valid policy. */
export function loadLocalHostPolicy(dataDir: string): GuardianPolicy {
  const { local } = hostPolicyFiles(dataDir)
  return fs.existsSync(local) ? loadPolicyFromFile(local) : defaultPolicy()
}

/**
 * The policy in force: the synced policy, else the local one, else the defaults. An unreadable
 * file falls back to the defaults, which are fail-closed; `guardian doctor` reports it.
 */
export function loadHostPolicy(dataDir: string): GuardianPolicy {
  const { synced } = hostPolicyFiles(dataDir)
  try {
    return fs.existsSync(synced) ? loadPolicyFromFile(synced) : loadLocalHostPolicy(dataDir)
  }
  catch {
    return defaultPolicy()
  }
}
