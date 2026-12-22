/** The `guardian update` command. */
import { loadEnrolmentConfig } from '@guardian/core'
import { type HostFeedResult, updateHostFeeds } from '../feeds'
import { type CliContext, type CommandResult, resolvePaths } from './context'

export async function runUpdateCommand(
  options: { json?: boolean, kind?: 'rules' | 'cve' | 'all' } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const enrolled = loadEnrolmentConfig(paths.enrolmentFile)
  if (!enrolled) {
    return {
      exitCode: 4,
      data: { error: 'Not enrolled' },
      humanText: 'Error: host is not enrolled. Run `guardian enrol <server> --token-stdin` to pull signed feeds.',
    }
  }

  const kinds: Array<'rules' | 'cve'> = options.kind && options.kind !== 'all' ? [options.kind] : ['rules', 'cve']
  const results = await updateHostFeeds({ enrolled, feedsDir: paths.feedsDir, kinds, fetchImpl: ctx.fetchImpl })
  const failed = results.filter(r => r.status === 'failed')

  const describe = (r: HostFeedResult): string => {
    if (r.status === 'failed')
      return `Feed ${r.kind}: refused, ${r.error}`
    if (r.status === 'unpublished')
      return `Feed ${r.kind}: nothing published on the server yet`
    return `Feed ${r.kind}: ${r.status === 'updated' ? 'updated' : 'up to date'} (v${r.version})`
  }

  return {
    exitCode: failed.length > 0 ? 4 : 0,
    // Named at the top, so text output goes to stderr and `--json` says why it failed.
    data: { results, ...(failed.length > 0 ? { error: failed.map(r => `${r.kind}: ${r.error}`).join('; ') } : {}) },
    humanText: results.map(describe).join('\n'),
  }
}
