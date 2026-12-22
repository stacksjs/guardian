/** Moving what a scan found into quarantine, one detection at a time. */
import * as fs from 'node:fs'
import type { QuarantineStore } from './quarantine'
import type { ScanReport } from './report'

export interface QuarantineFailure {
  path: string
  error: string
}

/** The file a detection names: a scan target that is a symlink stands for the file it points to. */
function detectedFile(filePath: string): string {
  return fs.lstatSync(filePath).isSymbolicLink() ? fs.realpathSync(filePath) : filePath
}

/**
 * Quarantine each file `report` found something in, and record it on the detection. A file that
 * cannot be quarantined keeps the action `reported` and is returned with the reason, so one
 * refusal never loses the report or leaves the files after it alone. `skip` names files to leave
 * in place, such as one the user restored over its detection.
 */
export function quarantineDetections(
  store: QuarantineStore,
  report: Pick<ScanReport, 'detections'>,
  options: { skip?: (filePath: string) => boolean } = {},
): QuarantineFailure[] {
  const failures: QuarantineFailure[] = []
  for (const det of report.detections) {
    if (!fs.existsSync(det.path) || options.skip?.(det.path))
      continue
    try {
      const rec = store.quarantineFile(detectedFile(det.path), { signature: det.signature, source: det.source, severity: det.severity })
      det.action = 'quarantined'
      det.quarantine = { storedAt: rec.storedPath, originalPath: rec.originalPath, size: rec.size }
    }
    catch (err) {
      failures.push({ path: det.path, error: err instanceof Error ? err.message : String(err) })
    }
  }
  return failures
}
