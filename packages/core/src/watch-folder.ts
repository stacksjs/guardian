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
 * Watch `dir`, with the folders below it where the system can (macOS and Windows).
 *
 * The system attaches a watcher some time after `fs.watch` returns, and on macOS starting or
 * stopping one interrupts the others in the process. A file that lands in that time raises no
 * event, now or later. So once the watcher has settled, the folder is read once, and a file that
 * changed after watching began, and after any event for it, is treated as an event of its own.
 */
export function watchFolder(dir: string, options: WatchFolderOptions): FolderWatcher {
  const recursive = process.platform === 'darwin' || process.platform === 'win32'
  const timers = new Map<string, ReturnType<typeof setTimeout>>()
  const startedAt = Date.now()
  let seen: Map<string, number> | null = new Map()
  let closed = false

  const changed = (candidate: string): void => {
    if (closed || options.skip?.(candidate))
      return
    clearTimeout(timers.get(candidate))
    timers.set(candidate, setTimeout(() => {
      timers.delete(candidate)
      options.onChange(candidate)
    }, options.debounceMs))
  }

  const watcher = fs.watch(dir, { recursive }, (_event, filename) => {
    if (!filename)
      return
    const candidate = path.join(dir, String(filename))
    seen?.set(candidate, Date.now())
    changed(candidate)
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
        if (stat && stat.ctimeMs >= (seen?.get(candidate) ?? startedAt))
          changed(candidate)
      }
    }
  }
  const settled = setTimeout(() => {
    void catchUp(dir).finally(() => { seen = null })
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
