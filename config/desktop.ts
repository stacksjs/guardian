import type { DesktopConfig } from '@stacksjs/types'
import process from 'node:process'
import { DESKTOP_BUILD_ENV, type DesktopBuild, ENGINE_RESOURCE } from '../app/Desktop/bundle'
import { GUARDIAN_VERSION } from '../packages/core/src/version'

/** What `scripts/build-desktop-app.ts` decided for the build it is running, else nothing. */
const build = JSON.parse(process.env[DESKTOP_BUILD_ENV] ?? '{}') as Partial<DesktopBuild>

/**
 * Guardian's native macOS app (P11.01), built with `bun run build:desktop`.
 *
 * Craft's AppKit host draws the window (`resources/native/Main.stx`) and the menu bar popover
 * (`resources/native/Tray.stx`). The app's main executable is the agent (`app/Desktop/Agent.ts`),
 * which runs the zav engine in process and watches the user's folders for new files.
 */
export default {
  macos: {
    appName: 'Guardian',
    bundleId: 'com.stacksjs.guardian',
    version: GUARDIAN_VERSION,
    buildNumber: build.buildNumber,
    output: build.output,
    minimumSystemVersion: '13.0',
    agent: build.engine
      ? { entry: build.engine.entry, resources: { [ENGINE_RESOURCE]: build.engine.library } }
      : true,
    // The square 1024px source; the build makes the `.icns` from it.
    icon: 'resources/assets/images/app-icon.png',
    nativeScreens: ['Main', 'Tray'],
    window: { width: 1120, height: 740, minWidth: 780, minHeight: 520 },
    // Guardian also has a main window, so it keeps its Dock icon and app menu.
    statusItems: [{
      id: 'guardian',
      icon: 'shield.lefthalf.filled',
      tooltip: 'Guardian',
      popover: { screen: 'Tray', width: 340, height: 360 },
      menu: [
        { id: 'open-guardian', label: 'Open Guardian' },
        { id: 'quick-scan', label: 'Quick Scan' },
        { separator: true },
        { id: 'quit', label: 'Quit Guardian' },
      ],
    }],
    usageDescriptions: {
      NSDownloadsFolderUsageDescription: 'Guardian scans files in your Downloads folder for malware.',
      NSDesktopFolderUsageDescription: 'Guardian scans files on your Desktop when you enable real-time protection or run a scan.',
      NSDocumentsFolderUsageDescription: 'Guardian scans files in your Documents folder when you enable real-time protection or run a scan.',
    },
    infoPlist: { NSUserNotificationAlertStyle: 'alert' },
    privacy: {
      tracking: false,
      accessedApiTypes: [
        // File sizes and times, read with stat by the agent. C617.1: files in the app's own
        // container (the signature database, quarantine and state). 3B52.1: files the user gave
        // access to (the watched folders, and what a scan reaches through Full Disk Access).
        { type: 'NSPrivacyAccessedAPICategoryFileTimestamp', reasons: ['C617.1', '3B52.1'] },
        // Elapsed time: the Bun runtime's timers read mach_absolute_time and
        // mach_continuous_time. 35F9.1: measuring time between events in the app.
        { type: 'NSPrivacyAccessedAPICategorySystemBootTime', reasons: ['35F9.1'] },
        // Craft's host keeps its menu bar and window preferences in NSUserDefaults. CA92.1:
        // information only the app itself reads.
        { type: 'NSPrivacyAccessedAPICategoryUserDefaults', reasons: ['CA92.1'] },
      ],
    },
  },
} satisfies DesktopConfig
