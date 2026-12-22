import { describe, expect, it } from 'bun:test'
import path from 'node:path'
import process from 'node:process'
import { config } from '@stacksjs/config'

/**
 * What a production Guardian server answers without asking who is calling.
 *
 * The framework mounts several hundred routes of its own beside Guardian's, and it decides which
 * of them need a session when they are registered, from the deployment: locally its dashboard API
 * is open by design. So this boots the routes in a separate process that looks like production
 * and requires every route that runs no middleware to be one of those below, each for a stated
 * reason. A framework upgrade or a bundle switched on that opens another route fails here until
 * someone has decided it should be open.
 */
const REVIEWED_OPEN_ROUTES: Record<string, string> = {
  // Guardian's own.
  'GET /api/health': 'readiness probe, reports only whether the database answers',
  'GET /api/openapi.json': 'the API description, which documents routes but holds no data',
  'POST /api/hosts/enrol': 'the single-use enrolment token in the body is the credential',

  // Signing in, which has to work before there is a session.
  'POST /login': 'password sign-in',
  'POST /verify-two-factor-login': 'second factor of a sign-in in progress',
  'GET /generate-authentication-options': 'passkey sign-in challenge',
  'POST /verify-authentication': 'passkey sign-in answer',
  'POST /auth/passkeys/authentication/options': 'passkey sign-in challenge',
  'POST /auth/passkeys/authentication': 'passkey sign-in answer',
  'POST /auth/magic-link': 'asks for a sign-in link by email',
  'POST /auth/magic-link/consume': 'the link\'s token is the credential',
  'POST /auth/refresh': 'the refresh token is the credential',
  'POST /password/forgot': 'asks for a reset link by email',
  'POST /password/verify-token': 'the reset token is the credential',
  'POST /password/reset': 'the reset token is the credential',
  'GET /verify-email/{id}/{token}': 'the signed link is the credential',
  'GET /email/change/{token}': 'the signed link is the credential',
  'GET /api/team-invitation-links/{token}': 'reads an invitation by its token; accepting it needs a session',
  'GET /api/dashboard/auth/me': 'answers who is signed in, which is nobody without a session',
  // The first administrator's setup link: its one-time token is the credential, both refuse once
  // an administrator exists, and only completing the setup consumes the link.
  'POST /api/dashboard/setup/validate': 'checks a setup link\'s one-time token without using it',
  'POST /api/dashboard/setup': 'the setup link\'s one-time token creates the first administrator',
  'POST /api/feedback/{token}': 'a reviewer\'s feedback link: the 256-bit token names one board and only adds a card',

  // OAuth: client credentials or tokens in the request are the credential.
  'GET /oauth/authorize': 'sends a signed-out caller to sign in',
  'POST /oauth/token': 'client credentials or code in the body',
  'POST /oauth/introspect': 'client credentials in the request',
  'POST /oauth/revoke': 'the token being revoked',
  'GET /.well-known/jwks.json': 'public signing keys',
  'GET /.well-known/oauth-authorization-server': 'public OAuth metadata',
  'GET /.well-known/openid-configuration': 'public OpenID metadata',

  // Mail the server sends. Unsubscribing has to work for anyone ever emailed.
  'GET /_stacks/email/unsubscribe/{token}': 'signed unsubscribe link',
  'POST /_stacks/email/unsubscribe/{token}': 'RFC 8058 one-click unsubscribe',
  'GET /api/email/unsubscribe': 'signed unsubscribe link',
  'POST /api/email/unsubscribe': 'RFC 8058 one-click unsubscribe',
  'GET /_stacks/mail/preview': 'answers 404 outside a local deployment',
  'GET /_stacks/mail/preview/{name}': 'answers 404 outside a local deployment',
  'GET /_stacks/mail/preview/{name}/raw': 'answers 404 outside a local deployment',

  // Provider callbacks: each checks its provider's signature and refuses when none is configured.
  'POST /webhooks/email/mailgun': 'Mailgun signature',
  'POST /webhooks/email/postmark': 'Postmark basic auth',
  'POST /webhooks/email/sendgrid': 'SendGrid signature',
  'POST /webhooks/email/ses': 'SNS signature',
  'POST /api/newsletter/webhooks/{provider}': 'provider signature',

  // Closed: Guardian replaces the framework's action with a 404 (app/Actions/ContactAction.ts).
  'POST /api/contact': 'closed, answers 404',

  // Static and cosmetic.
  'GET /robots.txt': 'crawler rules',
  'GET /sitemap.xml': 'the public site\'s page list',
  'GET /locale/{locale}': 'sets the display language',
}

interface Surface { total: number, open: string[] }

function productionSurface(): Surface {
  const result = Bun.spawnSync(['bun', path.resolve(import.meta.dir, '../support/open-routes.ts')], {
    cwd: path.resolve(import.meta.dir, '../..'),
    env: { ...process.env, APP_ENV: 'production', NODE_ENV: 'production', APP_URL: 'https://guardian.example.test' },
    stdout: 'pipe',
    stderr: 'pipe',
    timeout: 120_000,
    killSignal: 'SIGKILL',
  })
  const line = result.stdout.toString().split('\n').find(l => l.startsWith('OPEN_ROUTES '))
  if (!result.success || !line)
    throw new Error(`the route probe failed (exit ${result.exitCode}, signal ${result.signalCode ?? 'none'}): ${result.stderr.toString().slice(-2000)}`)
  return JSON.parse(line.slice('OPEN_ROUTES '.length)) as Surface
}

describe('the routes a production server answers without a session', () => {
  const surface = productionSurface()

  it('boots the whole router', () => {
    expect(surface.total).toBeGreaterThan(200)
    expect(surface.open).toContain('GET /api/health')
  })

  it('are each one somebody decided should be open', () => {
    const unreviewed = surface.open.filter(route => !Object.hasOwn(REVIEWED_OPEN_ROUTES, route)).sort()
    expect(unreviewed).toEqual([])
  })

  // Guardian leaves the framework's own models out of its schema, and the framework holds back a
  // route whose model has no table (stacksjs/stacks#2943). The SQLite database Guardian runs on has
  // those tables from before; a Postgres one built from Guardian's models does not, so a reviewed
  // route can be absent there without the list having gone stale.
  it.skipIf(config.database?.default === 'postgres')('still include every route reviewed here, so the list does not outlive what it describes', () => {
    const gone = Object.keys(REVIEWED_OPEN_ROUTES).filter(route => !surface.open.includes(route)).sort()
    expect(gone).toEqual([])
  })
})
