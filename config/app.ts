import type { AppConfig, ConfigValidator } from '@stacksjs/types'
import { env } from '@stacksjs/env'
import { appKeyProblem, isProductionEnv } from '../app/Guardian/app-key'

/**
 * **Application Configuration**
 *
 * This configuration defines all of your application options. Because Stacks is fully-typed,
 * you may hover any of the options below and the definitions will be provided. In case
 * you have any questions, feel free to reach out via Discord or GitHub Discussions.
 */
export default {
  name: env.APP_NAME ?? 'Guardian',
  // Shown on the starter page, the coming-soon page, and any page that sets
  // no description of its own.
  description: 'Guardian by Stacks.js, Inc. Low-memory anti-malware scanning, native macOS Endpoint Security protection, host hardening, and web firewall management.',
  env: env.APP_ENV ?? 'local',
  // A deploy sets APP_URL (config/cloud.ts). Left unset, this is the local host `buddy dev`
  // serves, the same one .env.example and config/email.ts name.
  url: env.APP_URL ?? 'guardian.localhost',
  redirectUrls: [],
  debug: env.DEBUG ?? false,
  key: env.APP_KEY,

  maintenanceMode: env.APP_MAINTENANCE ?? false,
  comingSoonMode: env.APP_COMING_SOON ?? false,
  comingSoonSecret: env.APP_COMING_SOON_SECRET ?? '',
  // docMode: true, // instead of example.com/docs, deploys example.com as main entry point for docs
  docMode: false,

  timezone: 'America/Los_Angeles',
  locale: 'en',
  fallbackLocale: 'en',
  // Not read: @stacksjs/security encrypts with AES-256-GCM, keyed from APP_KEY. Named here so the
  // configuration does not claim a cipher nothing uses.
  cipher: 'aes-256-gcm',

  // /sitemap.xml and /robots.txt are generated from resources/views, in dev
  // and production alike. A page that says `noindex` (a robots meta tag, or
  // `const noindex = true` in its server script) is left out, as are dynamic
  // [param] routes, error pages and anything robots.txt disallows. A file you
  // put in public/ wins over the generated one.
  seo: {
    sitemap: {
      // Concrete URLs for dynamic routes, e.g. '/products/blue-mug'.
      include: [],
      exclude: ['/dashboard', '/dashboard/**', '/app/**'],
    },
    robots: {
      // Added to the default '/api/'.
      disallow: ['/dashboard/', '/app/'],
    },
  },
} satisfies AppConfig

/**
 * A production server does not boot without a real APP_KEY: with a missing or placeholder key,
 * anyone could forge session cookies and decrypt the secrets Guardian stores.
 */
export const validate: ConfigValidator<AppConfig> = (app) => {
  if (!isProductionEnv(app.env))
    return undefined
  const problem = appKeyProblem(app.key)
  return problem ? `${problem}. Run \`./buddy key:generate\` and set APP_KEY to the key it writes.` : undefined
}
