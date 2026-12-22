/** Watching a folder for new and changed files, from the moment it is asked for. */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

export interface WatchFolderOptions {
  /** Called once a file has been quiet for this long, so a file still being written is not read. */
  debounceMs: number
  /** A path that changed: a file, a folder, or one that is gone again. */
  onChange: (changed: string) => void
  /** Paths to say nothing about. A skipped folder is not looked into. */
  skip?: (candidate: string) => boolean
  /** How long the system is given to attach the watcher before the catch-up looks around. */
  settleMs?: number
}

export interface FolderWatcher {
  close: () => void
}

const SETTLE_MS = 1_000

/**
 * Whether a file changed at or after `since`, by the times its file system keeps. Those run behind
 * the clock: Linux stamps a file with the last kernel tick, up to 10 ms ago, and a time with no
 * fraction comes from a file system that keeps whole seconds, or on FAT every second one. A file
 * changed just before `since` may count too, which costs one scan, where the reverse misses a file.
 */
function changedSince(ctimeMs: number, since: number): boolean {
  return ctimeMs >= since - (ctimeMs % 1_000 === 0 ? 2_000 : 10)
}

/**
 * Watch `dir`, with the folders below it where the system can (macOS and Windows).
 *
 * The system attaches a watcher some time after `fs.watch` returns, and on macOS starting or
 * stopping one interrupts the others in the process. A file that lands in that time raises no
 * event, now or later. So once the watcher has settled, the folder is read once, and a file that
 * changed after watching began, and is not as it was last passed on, is treated as an event.
 */
export function watchFolder(dir: string, options: WatchFolderOptions): FolderWatcher {
  const recursive = process.platform === 'darwin' || process.platform === 'win32'
  const timers = new Map<string, ReturnType<typeof setTimeout>>()
  const startedAt = Date.now()
  // The change time each file had when it was passed on, kept until the catch-up is done.
  let passedOn: Map<string, number> | null = new Map()
  let closed = false

  const changed = (candidate: string): void => {
    if (closed || options.skip?.(candidate))
      return
    clearTimeout(timers.get(candidate))
    timers.set(candidate, setTimeout(() => {
      timers.delete(candidate)
      if (passedOn) {
        const stat = fs.lstatSync(candidate, { throwIfNoEntry: false })
        if (stat)
          passedOn.set(candidate, stat.ctimeMs)
      }
      options.onChange(candidate)
    }, options.debounceMs))
  }

  const watcher = fs.watch(dir, { recursive }, (_event, filename) => {
    if (!filename)
      return
    changed(path.join(dir, String(filename)))
  })

  const catchUp = async (folder: string): Promise<void> => {
    // A folder that is gone or may not be read has nothing to catch up on, as for the watcher.
    const entries = await fs.promises.readdir(folder, { withFileTypes: true }).catch(() => [])
    for (const entry of entries) {
      const candidate = path.join(folder, entry.name)
      if (closed || options.skip?.(candidate))
        continue
      if (entry.isDirectory()) {
        if (recursive)
          await catchUp(candidate)
      }
      else if (entry.isFile()) {
        // The change time, not the modification time: a file moved here keeps its old one.
        const stat = await fs.promises.lstat(candidate).catch(() => null)
        if (stat && !timers.has(candidate) && changedSince(stat.ctimeMs, startedAt) && passedOn?.get(candidate) !== stat.ctimeMs)
          changed(candidate)
      }
    }
  }
  const settled = setTimeout(() => {
    void catchUp(dir).finally(() => { passedOn = null })
  }, options.settleMs ?? SETTLE_MS)

  return {
    close: () => {
      closed = true
      clearTimeout(settled)
      for (const timer of timers.values())
        clearTimeout(timer)
      timers.clear()
      watcher.close()
    },
  }
}
