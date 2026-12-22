/**
 * The scanning policy a host enforces, shared by the CLI and the daemon.
 *
 * - `policy.local.json` is the host's own policy. Guardian never writes it.
 * - `policy.json` is what `policy_sync` writes: the server's policy and suppressions, unmerged.
 *
 * The policy in force is the server's over the local one, merged each time it is read, so a
 * change to `policy.local.json` applies at once and not at the next sync. The local exclusions
 * and suppressions are kept, and every other field follows the server. Until the first sync, or
 * when the server assigns no policy, the local policy applies on its own.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import { type GuardianPolicy, defaultPolicy, loadPolicyFromFile, mergePolicies, parsePolicy, type PolicySuppression } from '@guardian/core'

export function hostPolicyFiles(dataDir: string): { synced: string, local: string } {
  return {
    synced: path.join(dataDir, 'policy.json'),
    local: path.join(dataDir, 'policy.local.json'),
  }
}

/** What the server last sent this host. */
export interface SyncedPolicy {
  /** Null when no policy is assigned to the host. */
  policy: GuardianPolicy | null
  suppressions: PolicySuppression[]
}

/** The server's suppressions: the ones its policy carries, and the ones on this host's findings. */
function serverLayer(synced: SyncedPolicy): Partial<GuardianPolicy> {
  return { ...(synced.policy ?? {}), suppressions: [...(synced.policy?.suppressions ?? []), ...synced.suppressions] }
}

/** Read `policy.json`. Throws when it is not a valid policy. */
function readSyncedPolicy(file: string): SyncedPolicy {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8')) as unknown
  // An earlier version wrote one policy, the server's already merged over the local one.
  if (raw === null || typeof raw !== 'object' || !('policy' in raw))
    return { policy: parsePolicy(raw), suppressions: [] }
  const { policy, suppressions } = raw as { policy: unknown, suppressions?: unknown }
  return {
    policy: policy === null ? null : parsePolicy(policy),
    suppressions: parsePolicy({ suppressions: suppressions ?? [] }).suppressions,
  }
}

/** Store what the server sent, whole or not at all. Throws when it is not a valid policy. */
export function saveSyncedPolicy(dataDir: string, synced: { policy: unknown, suppressions: PolicySuppression[] }): GuardianPolicy {
  const checked: SyncedPolicy = {
    policy: synced.policy === null || synced.policy === undefined ? null : parsePolicy(synced.policy),
    suppressions: parsePolicy({ suppressions: synced.suppressions }).suppressions,
  }
  const file = hostPolicyFiles(dataDir).synced
  fs.mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  const tmp = `${file}.${process.pid}.tmp`
  fs.writeFileSync(tmp, `${JSON.stringify(checked, null, 2)}\n`, { mode: 0o600 })
  fs.renameSync(tmp, file)
  return resolveHostPolicy(dataDir).policy
}

export interface HostPolicyState {
  policy: GuardianPolicy
  /** Where the policy in force came from. */
  source: 'synced' | 'local' | 'default'
  /** Which policy file exists but could not be used, why, and what applies instead; or null. */
  problem: string | null
}

function attempt<T>(file: string, read: (file: string) => T): { value: T | null, error: string | null } {
  if (!fs.existsSync(file))
    return { value: null, error: null }
  try {
    return { value: read(file), error: null }
  }
  catch (err) {
    return { value: null, error: `${path.basename(file)} is not a valid policy (${err instanceof Error ? err.message : String(err)})` }
  }
}

/**
 * The policy in force and where it came from. A file that is not a valid policy is left out, and
 * `problem` says which and why, so nothing that scans without it does so unaware. An invalid
 * `policy.json` leaves the defaults, which are fail-closed: the local policy alone could be
 * looser than what the server asked for.
 */
export function resolveHostPolicy(dataDir: string): HostPolicyState {
  const files = hostPolicyFiles(dataDir)
  const synced = attempt(files.synced, readSyncedPolicy)
  const local = attempt(files.local, loadPolicyFromFile)
  if (synced.error)
    return { policy: defaultPolicy(), source: 'default', problem: `${synced.error}, so the built-in defaults apply` }
  if (synced.value) {
    return {
      policy: mergePolicies(local.value ?? defaultPolicy(), serverLayer(synced.value)),
      source: synced.value.policy ? 'synced' : local.value ? 'local' : 'default',
      problem: local.error && `${local.error}, so only the server's policy applies`,
    }
  }
  if (local.error)
    return { policy: defaultPolicy(), source: 'default', problem: `${local.error}, so the built-in defaults apply` }
  return { policy: local.value ?? defaultPolicy(), source: local.value ? 'local' : 'default', problem: null }
}

/** The policy in force; see `resolveHostPolicy` for where it came from and any problem. */
export function loadHostPolicy(dataDir: string): GuardianPolicy {
  return resolveHostPolicy(dataDir).policy
}
