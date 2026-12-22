/** Reading `--min-severity`. */
import { SEVERITIES, type Severity } from '@guardian/core'
import { commandError, type CommandResult } from './context'

/** The --min-severity given, or null when it names no severity. */
export function parseMinSeverity(value?: string): Severity | null {
  if (!value)
    return 'info'
  const lower = value.toLowerCase()
  return SEVERITIES.includes(lower as Severity) ? lower as Severity : null
}

export function minSeverityError(value: string | undefined): CommandResult<{ error: string }> {
  return commandError(`--min-severity "${value}" is not a severity; use one of ${SEVERITIES.join(', ')}.`)
}
