import type { DesktopConfig } from '@stacksjs/types'

/**
 * Guardian native macOS application configuration (P11.01).
 *
 * Uses Craft's AppKit host with a native sidebar (`resources/native/Main.stx`), a menu bar
 * tray popover (`resources/views/app/tray.stx`), and a local agent (`app/Desktop/Agent.ts`)
 * that runs the zav engine in process and watches user folders for new files.
 */
export default {
  macos: {
    appName: 'Guardian',
    bundleId: 'com.stacksjs.guardian',
    agent: true,
    // The square 1024px source; the build makes the `.icns` from it.
    icon: 'resources/assets/images/app-icon.png',
    nativeScreens: ['Main'],
    window: { width: 1120, height: 740, minWidth: 780, minHeight: 520 },
  },
} satisfies DesktopConfig
