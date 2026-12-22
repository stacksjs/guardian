/**
 * Guardian's CLI commands, backed by `@guardian/core`, one module per command.
 *
 * Shared between the standalone `guardian` binary (`packages/cli/bin/guardian.ts`) and the
 * Stacks `buddy guardian:*` commands (`app/Commands/Guardian.ts`) so both emit identical JSON
 * and exit codes on the same inputs.
 */
export { type AuditCommandOptions, runAuditCommand } from './audit'
export { type CliContext, commandError, type CommandResult, isCommandError, processCliContext, resolveDataDir, writeCommandResult } from './context'
export { runDaemonCommand } from './daemon'
export { ENROLMENT_TOKEN_ENV, runEnrolCommand } from './enrol'
export { type HostCommandOptions, runHostCommand } from './host'
export { runQuarantineCommand } from './quarantine'
export { runScanCommand, type ScanCommandOptions } from './scan'
export { type DoctorCheckItem, type DoctorReport, runDoctorCommand, runStatusCommand } from './status'
export { runUpdateCommand } from './update'
export { runWatchCommand, type WatchCommandOptions, type WatchResult } from './watch'
