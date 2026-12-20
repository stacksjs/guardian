import { describe, expect, it } from 'bun:test'
import { randomBytes } from 'node:crypto'
import { appKeyProblem } from '../../app/Guardian/app-key'
import appConfig, { validate } from '../../config/app'

const generated = `base64:${randomBytes(32).toString('base64')}`

describe('the production APP_KEY', () => {
  it('refuses a missing, placeholder or short key and takes one key:generate writes', () => {
    expect(appKeyProblem(generated)).toBeNull()
    expect(appKeyProblem('k'.repeat(32))).toBeNull()
    expect(appKeyProblem(undefined)).toBe('APP_KEY is not set')
    expect(appKeyProblem('  ')).toBe('APP_KEY is not set')
    expect(appKeyProblem('base64:1234567890')).toBe('APP_KEY is a placeholder, not a key')
    expect(appKeyProblem('ChangeMe')).toBe('APP_KEY is a placeholder, not a key')
    expect(appKeyProblem(`base64:${randomBytes(16).toString('base64')}`)).toBe('APP_KEY decodes to 16 bytes, fewer than 32')
    expect(appKeyProblem('short-raw-key')).toBe('APP_KEY is 13 characters, fewer than 32')
  })

  it('stops a production boot only', async () => {
    expect(await validate({ ...appConfig, env: 'production', key: '' })).toContain('APP_KEY is not set')
    expect(await validate({ ...appConfig, env: 'prod', key: 'base64:1234567890' })).toContain('buddy key:generate')
    expect(await validate({ ...appConfig, env: 'production', key: generated })).toBeUndefined()
    expect(await validate({ ...appConfig, env: 'local', key: '' })).toBeUndefined()
  })
})
