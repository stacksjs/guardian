import type { RealtimeConfig } from '@stacksjs/types'

/**
 * Off. Nothing in Guardian broadcasts: the dashboard reads the API, and hosts reach the server
 * over HTTPS. The starter configuration enabled the feature with a WebSocket server bound to
 * 0.0.0.0:6001, so the framework mounted its realtime actions and created a `websockets` table
 * for a socket nobody opens.
 *
 * The file stays, holding only the switch: without it the framework's own default leaves the
 * feature on.
 */
export default {
  enabled: false,
} satisfies RealtimeConfig
