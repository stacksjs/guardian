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

export interface HostPolicyState {
  policy: GuardianPolicy
  /** Where the policy in force came from. */
  source: 'synced' | 'local' | 'default'
  /** Why the defaults are in force instead of a policy file that exists, or null. */
  problem: string | null
}

/**
 * The policy in force and where it came from: the synced policy, else the local one, else the
 * defaults. A file that is not a valid policy falls back to the defaults, which are fail-closed,
 * and `problem` says which file and why, so nothing that scans with them does so unaware.
 */
export function resolveHostPolicy(dataDir: string): HostPolicyState {
  const { synced, local } = hostPolicyFiles(dataDir)
  const file = fs.existsSync(synced) ? synced : fs.existsSync(local) ? local : null
  if (!file)
    return { policy: defaultPolicy(), source: 'default', problem: null }
  try {
    return { policy: loadPolicyFromFile(file), source: file === synced ? 'synced' : 'local', problem: null }
  }
  catch (err) {
    const reason = err instanceof Error ? err.message : String(err)
    return { policy: defaultPolicy(), source: 'default', problem: `${path.basename(file)} is not a valid policy (${reason}), so the built-in defaults apply` }
  }
}

/** The policy in force; see `resolveHostPolicy` for where it came from and any problem. */
export function loadHostPolicy(dataDir: string): GuardianPolicy {
  return resolveHostPolicy(dataDir).policy
}
