/**
 * What the daemon has done about each host command that the server has not acknowledged yet.
 *
 * - A command is recorded as started before it runs, and its outcome is recorded before the ack
 *   is sent. A command whose ack was lost is acknowledged again rather than run again, and one
 *   the daemon died in the middle of is known to have been interrupted.
 * - Entries belong to one enrolment. Command ids are only unique on the server that issued them,
 *   so entries from an earlier enrolment are dropped instead of being taken for the new server's.
 * - A journal that cannot be read is set aside and a new one started: it must not stop the host
 *   from taking commands.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import type { HostCommand } from '@guardian/core'

export interface CommandOutcome {
  status: 'completed' | 'failed'
  result: Record<string, unknown>
}

export type AckEntry = { kind: HostCommand['kind'] } & (CommandOutcome | { status: 'started' })
type StoredEntry = AckEntry & { enrolment?: string }

export function isFinished(entry: AckEntry): entry is { kind: HostCommand['kind'] } & CommandOutcome {
  return entry.status !== 'started'
}

export class AckJournal {
  /** `enrolment` names the server and host the entries are for. */
  constructor(private readonly file: string, private readonly enrolment: string) {}

  private read(): Record<string, StoredEntry> {
    let text: string
    try {
      text = fs.readFileSync(this.file, 'utf8')
    }
    catch (err) {
      if ((err as NodeJS.ErrnoException).code === 'ENOENT')
        return {}
      throw err
    }
    let parsed: unknown
    try {
      parsed = JSON.parse(text)
    }
    catch {
      parsed = null
    }
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
      fs.renameSync(this.file, `${this.file}.corrupt`)
      return {}
    }
    // An entry written before enrolments were recorded is taken to be for the current one.
    return Object.fromEntries(Object.entries(parsed as Record<string, StoredEntry>)
      .filter(([, entry]) => entry !== null && typeof entry === 'object' && (entry.enrolment ?? this.enrolment) === this.enrolment))
  }

  private write(entries: Record<string, StoredEntry>): void {
    fs.mkdirSync(path.dirname(this.file), { recursive: true, mode: 0o700 })
    const tmp = `${this.file}.${process.pid}.tmp`
    fs.writeFileSync(tmp, `${JSON.stringify(entries)}\n`, { mode: 0o600 })
    fs.renameSync(tmp, this.file)
  }

  get(id: number): AckEntry | null {
    return this.read()[String(id)] ?? null
  }

  /** Finished commands whose outcome the server has not taken yet. */
  unacknowledged(): Array<{ id: number, kind: HostCommand['kind'] } & CommandOutcome> {
    return Object.entries(this.read()).flatMap(([id, entry]) => isFinished(entry)
      ? [{ id: Number(id), kind: entry.kind, status: entry.status, result: entry.result }]
      : [])
  }

  record(id: number, entry: AckEntry): void {
    this.write({ ...this.read(), [String(id)]: { ...entry, enrolment: this.enrolment } })
  }

  clear(id: number): void {
    const entries = this.read()
    delete entries[String(id)]
    this.write(entries)
  }

  /** Forget interrupted commands the server no longer lists: it has closed them itself. */
  dropStartedExcept(listed: ReadonlySet<number>): void {
    const entries = this.read()
    const kept = Object.entries(entries).filter(([id, entry]) => isFinished(entry) || listed.has(Number(id)))
    if (kept.length < Object.keys(entries).length)
      this.write(Object.fromEntries(kept))
  }
}
