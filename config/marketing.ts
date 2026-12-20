import type { MarketingConfig } from '@stacksjs/types'

/**
 * Off. The marketing bundle brings campaigns, email lists, social posts and their dashboard
 * routes, none of which an operator console needs. Guardian keeps no mailing list either, which
 * config/email.ts says by leaving out the newsletter signup.
 */
export default {
  enabled: false,
} satisfies MarketingConfig
