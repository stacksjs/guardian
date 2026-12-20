/**
 * Guardian's colours, declared once.
 *
 * Every layout used to carry its own copy of these custom properties, and the dashboard and the
 * tray each carried the dark set twice, once for the theme switch and once for the system
 * preference, so the copies drifted. `<ThemePalette />` renders the CSS from this table.
 *
 * Each pair has been checked for WCAG AA (4.5:1) where the layouts use it together: muted and
 * accent text on every surface, and each status colour on its own soft background.
 */

export interface Shade { light: string, dark: string }
export type Palette = Readonly<Record<string, Shade>>

/** The operator surfaces: the dashboard and the tray. */
export const APP_PALETTE = {
  'canvas': { light: '#fdfdfc', dark: '#141916' },
  'surface': { light: '#f5f7f4', dark: '#1b221e' },
  'surface-raised': { light: '#ffffff', dark: '#212a24' },
  'text': { light: '#1c221e', dark: '#e9eee7' },
  'muted': { light: '#5d6760', dark: '#9ea9a0' },
  'border': { light: '#e1e6df', dark: '#303a32' },
  'accent': { light: '#2f5c3e', dark: '#9ec09a' },
  'accent-soft': { light: '#e7f0e9', dark: '#263728' },
  'button': { light: '#203a29', dark: '#d9e7d4' },
  'button-text': { light: '#f8faf7', dark: '#18261b' },
  'danger': { light: '#b42318', dark: '#f97066' },
  'danger-soft': { light: '#fef3f2', dark: '#3a1d1c' },
  'warn': { light: '#a15c07', dark: '#f7b731' },
  'warn-soft': { light: '#fffaeb', dark: '#352a14' },
  'ok': { light: '#1d6f42', dark: '#5dd39e' },
  'ok-soft': { light: '#ecfdf3', dark: '#1a3326' },
} as const satisfies Palette

/**
 * The public site: the same colours, with a darker muted grey for its long paragraphs, which
 * read for longer than a dashboard label, and the two shades its architecture diagram draws in.
 */
export const SITE_PALETTE = {
  ...APP_PALETTE,
  'muted': { light: '#505953', dark: '#b0bbb1' },
  'diagram': { light: '#edf2ed', dark: '#1e2921' },
  'connector': { light: '#bfc9bf', dark: '#4c5c4e' },
} as const satisfies Palette

export const PALETTES = { app: APP_PALETTE, site: SITE_PALETTE } as const
export type PaletteName = keyof typeof PALETTES

function declarations(palette: Palette, tone: keyof Shade, indent: string): string {
  return Object.entries(palette).map(([name, shade]) => `${indent}--${name}: ${shade[tone]};`).join('\n')
}

/**
 * The palette as CSS: light by default, dark when the page carries the `dark` class (the theme
 * switch, `useColorMode()`), and dark when the system prefers it unless the page carries `light`.
 * The last block is what keeps a dark-mode visitor from a white flash before any script runs.
 */
export function paletteCss(palette: Palette): string {
  return [
    `:root {\n  color-scheme: light dark;\n${declarations(palette, 'light', '  ')}\n}`,
    `.dark, html.dark {\n${declarations(palette, 'dark', '  ')}\n}`,
    `@media (prefers-color-scheme: dark) {\n  :root:not(.light) {\n${declarations(palette, 'dark', '    ')}\n  }\n}`,
  ].join('\n')
}
