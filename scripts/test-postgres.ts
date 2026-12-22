#!/usr/bin/env bun
/**
 * Run the test suite against Postgres.
 *
 * Usage:
 *   bun run test:postgres [bun test arguments...]
 *
 * The server comes from one of two places:
 * - CI: the pantry action's `services: postgres@...` starts one for the job and exports
 *   `PGHOST`, `PGPORT`, `PGUSER` and `PGPASSWORD`, which are used as they are.
 * - A workstation: the project's own Postgres service, which pantry installs from deps.yaml
 *   (the `test` service group) and starts here. Its port is the one pantry assigned this
 *   project, read from `pantry services:ports --json` (pantry 0.11.235 or newer).
 *
 * Either way the suite runs against a database named `guardian_test`, created when it is
 * missing. The test harness refuses to empty a database without `test` in its name.
 */
import { realpathSync } from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'
import { SQL } from 'bun'

const root = path.resolve(import.meta.dir, '..')
const database = 'guardian_test'

interface Server {
  host: string
  port: number
  username: string
  password: string
}

interface PortAssignment {
  service: string
  port: number
  root?: string
}

function run(command: string[]): string {
  const result = Bun.spawnSync(command, { cwd: root, stdout: 'pipe', stderr: 'pipe' })
  if (result.exitCode !== 0)
    throw new Error(`${command.join(' ')} failed:\n${result.stderr.toString().trim() || result.stdout.toString().trim()}`)
  return result.stdout.toString()
}

function canonical(dir: string): string {
  try {
    return realpathSync(dir)
  }
  catch {
    return dir
  }
}

/** The ports pantry gave out, as JSON, which it prints from 0.11.235 on. */
function servicePorts(): string {
  try {
    return run(['pantry', 'services:ports', '--json'])
  }
  catch (err) {
    if (String(err).includes(`Unknown option '--json'`))
      throw new Error(`${run(['pantry', '--version']).trim()} is too old for this: it needs 0.11.235 or newer. Run \`pantry upgrade\`, or name a server with PGHOST and PGPORT.`)
    throw err
  }
}

/**
 * This project's Postgres, on the port pantry assigned it. `pantry start test` starts the
 * services in the `test` group of deps.yaml, which names Postgres.
 */
function pantryServer(): Server {
  run(['pantry', 'start', 'test'])
  const { assignments = [] } = JSON.parse(servicePorts()) as { assignments?: PortAssignment[] }
  const here = canonical(root)
  const assigned = assignments.find(a => a.service === 'postgres' && !!a.root && canonical(a.root) === here)
  if (!assigned)
    throw new Error('pantry started postgres but reports no port for this project. Check `pantry services:ports`.')
  // pantry's cluster trusts local connections as the postgres superuser.
  return { host: '127.0.0.1', port: assigned.port, username: 'postgres', password: '' }
}

function environmentServer(): Server | undefined {
  const { PGHOST, PGPORT, PGUSER, PGPASSWORD } = process.env
  if (!PGHOST || !PGPORT)
    return undefined
  return { host: PGHOST, port: Number(PGPORT), username: PGUSER || 'postgres', password: PGPASSWORD ?? '' }
}

async function ensureDatabase(server: Server): Promise<void> {
  // CREATE DATABASE cannot run inside the database it creates, so ask the maintenance one.
  const sql = new SQL({ hostname: server.host, port: server.port, username: server.username, password: server.password, database: 'postgres' })
  try {
    const existing = await sql`SELECT 1 FROM pg_database WHERE datname = ${database}`
    if (existing.length === 0)
      await sql.unsafe(`CREATE DATABASE "${database}"`)
  }
  finally {
    await sql.close()
  }
}

const server = environmentServer() ?? pantryServer()
await ensureDatabase(server)

const tests = Bun.spawn(['bun', 'test', ...process.argv.slice(2)], {
  cwd: root,
  stdio: ['inherit', 'inherit', 'inherit'],
  env: {
    ...process.env,
    DB_CONNECTION: 'postgres',
    DB_HOST: server.host,
    DB_PORT: String(server.port),
    DB_USERNAME: server.username,
    DB_PASSWORD: server.password,
    DB_DATABASE: database,
  },
})
process.exit(await tests.exited)
