import type { CloudConfig } from '@stacksjs/types'
import type { CloudConfig as TsCloudConfig } from '@stacksjs/ts-cloud'
import { env } from '@stacksjs/env'

const APP_SLUG = 'guardian'
const APP_DOMAIN = env.APP_DOMAIN || 'guardian.stacksjs.com'
const PORT_MAIN = 3540
const PORT_API = 3548

// Published feed blobs, CVE feed mirror (GUARDIAN_FEED_DIR, docs/FEEDS.md), and SQLite state
// must outlive atomic releases. Both sites share the same paths; only `main` runs migrations.
const STATE_DIR = `/var/lib/${APP_SLUG}`
const FEED_STATE = { path: 'storage/guardian', target: `/var/www/${APP_SLUG}-shared/storage/guardian` }

function sharedState(seed: boolean) {
  return [
    { path: 'database/stacks.sqlite', target: `${STATE_DIR}/stacks.sqlite`, seed },
    { ...FEED_STATE, seed },
  ]
}

const SHARED_ENV = {
  HOST: '127.0.0.1',
  APP_ENV: 'production',
  NODE_ENV: 'production',
  APP_NAME: 'Guardian',
  APP_URL: `https://${APP_DOMAIN}`,
  APP_DOMAIN,
  APP_KEY: env.APP_KEY || '',
  DB_CONNECTION: 'sqlite',
}

/**
 * guardian.stacksjs.com: Guardian product site and operator surface, deployed
 * as a tenant on the shared Stacks Hetzner box (`cloud.attachTo: 'stacks'`).
 *
 * Ports 3540/3548 verified unused on the box.
 */
export const tsCloud: TsCloudConfig = {
  project: {
    name: APP_SLUG,
    slug: APP_SLUG,
    region: 'us-east-1',
  },

  stateDir: 'storage/cloud',

  cloud: {
    provider: 'hetzner',
    attachTo: 'stacks',
  },

  mode: 'server',

  environments: {
    production: {
      type: 'production',
      deployBranch: 'main',
      region: 'us-east-1',
      variables: {
        APP_ENV: 'production',
        NODE_ENV: 'production',
        LOG_LEVEL: 'info',
      },
    },
  },

  infrastructure: {
    dns: {
      provider: 'cloudflare',
      domain: 'stacksjs.com',
    },

    compute: {
      instances: 1,
      size: 'small',
      disk: {
        size: 20,
        type: 'ssd',
        encrypted: true,
      },
      webServer: 'rpx',
      proxy: {
        engine: 'rpx',
        onDemandTls: true,

        cdn: {
          provider: 'cloudflare',
          frontedHosts: [APP_DOMAIN],
          cloudflare: {
            settings: {
              ssl: 'strict',
              alwaysUseHttps: true,
              minTlsVersion: '1.2',
              brotli: true,
              http3: true,
              emailObfuscation: false,
            },
            cache: {
              assetEdgeTtl: 2592000,
              documentEdgeTtl: 300,
              bypassPaths: ['/api/', '/_stacks/', '/dashboard', '/app/'],
            },
            purgeOnDeploy: true,
          },
        },
      },
    },
  },

  sites: {
    main: {
      root: '.',
      path: '/',
      domain: APP_DOMAIN,
      start: 'bun node_modules/@stacksjs/buddy/dist/serve-entry.js',
      port: PORT_MAIN,
      exclude: ['storage/framework/desktop/macos/Guardian.app', 'storage/framework/stx'],
      sharedPaths: sharedState(true),
      preStart: [
        'bun install --frozen-lockfile',
        'bun node_modules/@stacksjs/buddy/dist/cli.js migrate',
      ],
      env: {
        ...SHARED_ENV,
        PORT_API: String(PORT_API),
        API_URL: `http://127.0.0.1:${PORT_API}`,
      },
    },

    api: {
      root: '.',
      start: 'bun node_modules/@stacksjs/actions/dist/serve/api.js',
      port: PORT_API,
      exclude: ['storage/framework/desktop/macos/Guardian.app', 'storage/framework/stx'],
      sharedPaths: sharedState(false),
      preStart: ['bun install --frozen-lockfile'],
      env: {
        ...SHARED_ENV,
        PORT_API: String(PORT_API),
      },
    },
  },
}

const config: CloudConfig = {}

export default config
