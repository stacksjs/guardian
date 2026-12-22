import { type ScanReport, SEVERITIES } from '../../src/report'

const RFC3339_WITH_ZONE = /^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?(?:Z|[+-]\d{2}:?\d{2})$/i

/** What the server's ingest schema would refuse in `report`, for checking what an agent builds. */
export function validateScanReportForIngest(report: ScanReport): string[] {
  const errors: string[] = []
  if (!report.scanKey || report.scanKey.length > 64)
    errors.push('scanKey must be 1 to 64 characters')
  if (!report.target || report.target.length > 1024)
    errors.push('target must be 1 to 1024 characters')
  if (!RFC3339_WITH_ZONE.test(report.startedAt))
    errors.push('startedAt must be an RFC 3339 timestamp with a zone')
  if (report.finishedAt && !RFC3339_WITH_ZONE.test(report.finishedAt))
    errors.push('finishedAt must be an RFC 3339 timestamp with a zone')
  if (!Number.isInteger(report.files) || report.files < 0)
    errors.push('files must be a non-negative integer')
  if (!Number.isInteger(report.bytes) || report.bytes < 0)
    errors.push('bytes must be a non-negative integer')
  if (!Number.isInteger(report.limited) || report.limited < 0)
    errors.push('limited must be a non-negative integer')
  if (!Number.isInteger(report.errors) || report.errors < 0)
    errors.push('errors must be a non-negative integer')
  if (!Array.isArray(report.detections)) {
    errors.push('detections must be an array')
  }
  else {
    for (let i = 0; i < report.detections.length; i++) {
      const d = report.detections[i]!
      if (!d.path || d.path.length > 4096)
        errors.push(`detections[${i}].path must be 1 to 4096 characters`)
      if (!d.signature || d.signature.length > 255)
        errors.push(`detections[${i}].signature must be 1 to 255 characters`)
      if (!SEVERITIES.includes(d.severity))
        errors.push(`detections[${i}].severity must be one of ${SEVERITIES.join(', ')}`)
      if (d.sha256 && !/^[0-9a-f]{64}$/i.test(d.sha256))
        errors.push(`detections[${i}].sha256 must be a 64-character hex digest`)
    }
  }
  return errors
}
