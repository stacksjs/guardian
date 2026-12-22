/** The `guardian enrol` command. */
import * as os from 'node:os'
import {
  currentPlatform,
  enrolmentServerUrl,
  EnrolmentUrlError,
  GUARDIAN_VERSION,
  GuardianApiClient,
  type HostRole,
  saveEnrolmentConfig,
} from '@guardian/core'
import { type CliContext, type CommandResult, resolvePaths } from './context'

/** The variable `guardian enrol` reads its token from when none is given otherwise. */
export const ENROLMENT_TOKEN_ENV = 'GUARDIAN_ENROLMENT_TOKEN'

async function readProcessStdin(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin)
    chunks.push(Buffer.from(chunk))
  return Buffer.concat(chunks).toString('utf8')
}

/**
 * Enrol this host. The token is best given on standard input (`tokenStdin`) or in
 * `GUARDIAN_ENROLMENT_TOKEN`: on the command line it shows in the process list and the shell's
 * history. The server must be https, or http to this machine, unless `allowInsecureHttp`.
 */
export async function runEnrolCommand(
  serverUrl: string,
  token: string | undefined,
  options: { json?: boolean, name?: string, role?: HostRole, tokenStdin?: boolean, allowInsecureHttp?: boolean } = {},
  ctx: CliContext = {},
): Promise<CommandResult> {
  const refuse = (error: string): CommandResult => ({ exitCode: 4, data: { error }, humanText: `Error: ${error}` })
  if (!serverUrl)
    return refuse('usage is `guardian enrol <server> --token-stdin`, with the token on standard input')
  if (token && options.tokenStdin)
    return refuse('give the token once: on standard input with --token-stdin, or as an argument, not both')

  if (token)
    ctx.stderr?.(`Warning: a token given as an argument shows in the process list and the shell's history. Use --token-stdin, or set ${ENROLMENT_TOKEN_ENV}.`)

  let given = token?.trim()
  if (!given && options.tokenStdin)
    given = (await (ctx.readStdin ?? readProcessStdin)()).split(/\r?\n/, 1)[0]!.trim()
  if (!given && !options.tokenStdin)
    given = (ctx.env ?? process.env)[ENROLMENT_TOKEN_ENV]?.trim()
  if (!given)
    return refuse(options.tokenStdin ? 'no enrolment token on standard input' : `no enrolment token: pass --token-stdin and give it on standard input, or set ${ENROLMENT_TOKEN_ENV}`)

  let baseUrl: string
  try {
    baseUrl = enrolmentServerUrl(serverUrl, { allowInsecureHttp: options.allowInsecureHttp })
  }
  catch (err) {
    if (err instanceof EnrolmentUrlError && err.reason === 'plaintext')
      return refuse(`${err.message}, or pass --allow-insecure-http to send them in plaintext anyway`)
    return refuse(err instanceof Error ? err.message : String(err))
  }

  const paths = resolvePaths(ctx)
  const hostName = options.name ?? os.hostname()
  const role: HostRole = options.role ?? (process.platform === 'darwin' ? 'desktop' : 'server')
  const api = new GuardianApiClient({ baseUrl, fetchImpl: ctx.fetchImpl })

  try {
    const enrolled = await api.enrol({
      token: given,
      name: hostName,
      platform: currentPlatform(),
      role,
      agentVersion: GUARDIAN_VERSION,
    })

    saveEnrolmentConfig(paths.enrolmentFile, {
      serverUrl: api.baseUrl,
      hostId: enrolled.hostId,
      hostName,
      nodeId: enrolled.nodeId,
      credential: enrolled.credential,
      feedKey: enrolled.feedKey,
      enrolledAt: new Date().toISOString(),
    })

    return {
      exitCode: 0,
      data: {
        serverUrl: api.baseUrl,
        hostId: enrolled.hostId,
        hostName,
        nodeId: enrolled.nodeId,
        feedKeyPinned: Boolean(enrolled.feedKey),
      },
      humanText: `Enrolled host "${hostName}" (#${enrolled.hostId}, node ${enrolled.nodeId}) with ${api.baseUrl}.`,
    }
  }
  catch (err) {
    return {
      exitCode: 4,
      data: { error: err instanceof Error ? err.message : String(err) },
      humanText: `Enrolment failed: ${err instanceof Error ? err.message : String(err)}`,
    }
  }
}
