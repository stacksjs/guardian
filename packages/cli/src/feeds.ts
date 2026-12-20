/**
 * Signed feed updates for the CLI (`guardian update`) and the daemon (`feed_update`).
 *
 * Both go through `updateFeed` from @guardian/core, which:
 * - verifies the manifest against the feed key pinned at enrolment;
 * - refuses rollbacks;
 * - checks the downloaded artifact's size, digest, header version and its own signature;
 * - installs it atomically.
 * The installed file is untouched on any failure.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import { FeedError, type FeedKind, type StoredEnrolmentConfig, updateFeed } from '@guardian/core'

export interface HostFeedResult {
  kind: FeedKind
  /** `unpublished`: the server has nothing for this kind yet, which is not a failure. */
  status: 'current' | 'updated' | 'unpublished' | 'failed'
  version?: number
  sha256?: string | null
  error?: string
  code?: string
}

export function feedInstallPath(feedsDir: string, kind: FeedKind): string {
  return path.join(feedsDir, kind === 'rules' ? 'rules.zavrules' : 'cve.zavcve')
}

export async function updateHostFeeds(options: {
  enrolled: StoredEnrolmentConfig
  feedsDir: string
  kinds: FeedKind[]
  fetchImpl?: typeof fetch
}): Promise<HostFeedResult[]> {
  const publicKey = options.enrolled.feedKey?.publicKey
  if (!publicKey) {
    return options.kinds.map(kind => ({
      kind,
      status: 'failed',
      code: 'config',
      error: 'No feed key was pinned when this host enrolled, so no feed can be verified. Re-enrol the host.',
    }))
  }

  fs.mkdirSync(options.feedsDir, { recursive: true, mode: 0o700 })
  const fetchImpl = options.fetchImpl
  const results: HostFeedResult[] = []
  for (const kind of options.kinds) {
    try {
      const res = await updateFeed({
        server: options.enrolled.serverUrl,
        credential: options.enrolled.credential,
        kind,
        publicKey,
        installPath: feedInstallPath(options.feedsDir, kind),
        ...(fetchImpl ? { fetch: (input: string, init: RequestInit) => fetchImpl(input, init) } : {}),
      })
      // Agents before signed updates kept an unsigned state file under this name.
      fs.rmSync(path.join(options.feedsDir, `${kind}.state.json`), { force: true })
      results.push({ kind, status: res.status, version: res.version, sha256: res.sha256 })
    }
    catch (err) {
      if (err instanceof FeedError && err.code === 'unpublished') {
        results.push({ kind, status: 'unpublished' })
        continue
      }
      results.push({
        kind,
        status: 'failed',
        ...(err instanceof FeedError ? { code: err.code } : {}),
        error: err instanceof Error ? err.message : String(err),
      })
    }
  }
  return results
}
