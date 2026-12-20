/**
 * Whether APP_KEY is fit to protect a production server. It signs and encrypts session cookies
 * and encrypts the secrets Guardian stores (WAF controller and alert channel credentials), so a
 * missing, placeholder or short key is as good as a published one.
 */

/** Values seen as APP_KEY that are not keys: placeholders, and the default config/env.ts once had. */
const NOT_KEYS = new Set(['base64:1234567890', '1234567890', 'base64:', 'changeme', 'secret', 'your-app-key', 'your_app_key', 'placeholder', 'replace-me', 'replace_me', 'app_key', 'default', 'test', 'password'])

/** `buddy key:generate` writes 32 random bytes, base64-encoded; a raw key needs as many characters. */
export const MIN_APP_KEY_BYTES = 32

/** What is wrong with the key for production, or null when nothing is. */
export function appKeyProblem(key: string | null | undefined): string | null {
  const value = (key ?? '').trim()
  if (!value)
    return 'APP_KEY is not set'
  if (NOT_KEYS.has(value.toLowerCase()))
    return 'APP_KEY is a placeholder, not a key'
  if (value.toLowerCase().startsWith('base64:')) {
    const bytes = Buffer.from(value.slice('base64:'.length), 'base64').length
    if (bytes < MIN_APP_KEY_BYTES)
      return `APP_KEY decodes to ${bytes} bytes, fewer than ${MIN_APP_KEY_BYTES}`
    return null
  }
  if (value.length < MIN_APP_KEY_BYTES)
    return `APP_KEY is ${value.length} characters, fewer than ${MIN_APP_KEY_BYTES}`
  return null
}

/** Whether `env` names a production environment, as config/app.ts reads APP_ENV. */
export function isProductionEnv(env: string | null | undefined): boolean {
  return env === 'production' || env === 'prod'
}
