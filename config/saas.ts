import type { SaasConfig } from '@stacksjs/types'

/**
 * Nothing for sale. Guardian is not sold through its own server: there is no checkout, no
 * subscription, no coupon and no invoice. Every list is set, and set empty, rather than the file
 * removed or a key left out, because the framework fills anything missing with its own example
 * plans, products and coupon.
 */
export default {
  plans: [],
  products: [],
  coupons: [],
  currencies: [],
  webhook: {
    endpoint: '',
    secret: '',
  },
} satisfies SaasConfig
