/** The `guardian quarantine` command. */
import { EngineClient, EngineUnavailableError, QuarantineStore } from '@guardian/core'
import { resolveHostPolicy } from '../host-policy'
import { type CliContext, type CommandResult, resolvePaths } from './context'
import { formatBytes } from './format'

export async function runQuarantineCommand(
  action: 'ls' | 'restore' | 'rm' | 'prune',
  id?: string,
  options: { json?: boolean, override?: boolean, reason?: string, yes?: boolean, days?: number, includeHeld?: boolean, includeOrphans?: boolean } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const paths = resolvePaths(ctx)
  const store = new QuarantineStore(paths.quarantineDir)

  if (action === 'ls') {
    const records = store.list()
    const lines = records.length === 0
      ? ['Quarantine is empty.']
      : records.map(r => `${r.id}  [${r.state}]  ${r.signature}  ${r.originalPath}  (${formatBytes(r.size)})`)
    return { exitCode: 0, data: { records }, humanText: lines.join('\n') }
  }

  if (action === 'prune') {
    if ((options.includeHeld || options.includeOrphans) && !options.yes) {
      return {
        exitCode: 4,
        data: { error: 'Confirmation required' },
        humanText: `Refusing to delete ${options.includeHeld ? 'held quarantine blobs' : 'orphan quarantine blobs'} without --yes.`,
      }
    }
    const result = store.prune({
      olderThanDays: options.days ?? 30,
      includeHeld: Boolean(options.includeHeld),
      includeOrphans: Boolean(options.includeOrphans),
    })
    const keptOrphans = result.orphanBlobs - result.prunedOrphanBlobs
    return {
      exitCode: 0,
      data: result,
      humanText: [
        `Pruned ${result.prunedRecords} quarantine record(s), ${result.prunedHeldBlobs} held blob(s), and ${result.prunedOrphanBlobs} orphan blob(s) (${result.remainingRecords} remaining).`,
        ...(keptOrphans > 0 ? [`Kept ${keptOrphans} blob(s) no record names; one may be the only copy of a file. Delete them with --include-orphans --yes.`] : []),
      ].join('\n'),
    }
  }

  if (!id)
    return { exitCode: 4, data: { error: 'Missing quarantine id' }, humanText: `Error: specify a quarantine record id for \`guardian quarantine ${action} <id>\`.` }

  if (!options.yes) {
    return {
      exitCode: 4,
      data: { error: 'Confirmation required' },
      humanText: action === 'rm'
        ? `Refusing permanent delete of ${id} without --yes.`
        : `Refusing restore of ${id} without --yes.`,
    }
  }

  if (action === 'restore') {
    const { policy, problem } = resolveHostPolicy(paths.dir)
    if (problem)
      ctx.stderr?.(`Warning: ${problem}.`)
    const engine = new EngineClient({ ...ctx.engineOptions, policy })
    try {
      // An engine that cannot open leaves the baseline, whose clean verdict restoreVerdict refuses.
      try {
        await engine.open()
      }
      catch (err) {
        if (!(err instanceof EngineUnavailableError))
          throw err
      }
      const record = await store.restore(id, {
        overrideSignature: Boolean(options.override),
        reason: options.reason,
        rescan: bytes => engine.restoreVerdict(bytes),
      })
      return {
        exitCode: 0,
        data: { record },
        humanText: `Restored ${record.originalPath} (id ${record.id}${record.restoreOverride ? ', signature override recorded' : ''}).`,
      }
    }
    catch (err) {
      return {
        exitCode: 4,
        data: { error: err instanceof Error ? err.message : String(err) },
        humanText: `Error: ${err instanceof Error ? err.message : String(err)}`,
      }
    }
    finally {
      await engine.close()
    }
  }

  try {
    const record = store.remove(id, { reason: options.reason })
    return {
      exitCode: 0,
      data: { record },
      humanText: `Permanently deleted quarantine item ${record.id} (${record.originalPath}).`,
    }
  }
  catch (err) {
    return {
      exitCode: 4,
      data: { error: err instanceof Error ? err.message : String(err) },
      humanText: `Error: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}
