import type { AnalyticsConfig } from '@stacksjs/types'

/**
 * Off. Guardian's privacy page (resources/views/privacy.stx) says it includes no analytics
 * trackers, and the operator console shows fleet data, so no page carries a tracking tag. stx
 * emits the AnalyticsHQ tag unless `enabled` is false, so a site id set in an environment file is
 * not enough to turn it on by accident; changing this is a change to the privacy page too.
 */
export default {
  driver: 'analyticshq',
  enabled: false,
  injectHead: false,
  environments: [],

  drivers: {
    analyticshq: {
      siteId: '',
    },
  },
} satisfies AnalyticsConfig
