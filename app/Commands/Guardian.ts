// Exposes the Guardian CLI inside the Stacks app as `buddy guardian:*` commands (P10.05). The
// commands are the ones the standalone `guardian` binary registers, so both take the same flags
// and print the same JSON, text and exit codes.
import { defineCommand } from '@stacksjs/cli'
import { registerGuardianCommands } from '../../packages/cli/src/index'

export default defineCommand(cli => registerGuardianCommands(cli, { prefix: 'guardian:' }))
