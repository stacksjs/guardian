import path from 'node:path'
import { renderTemplate } from '@stacksjs/stx'
import ui from '../../config/ui'

const root = path.resolve(import.meta.dir, '../..')

/**
 * Render a view under `resources/views` exactly as the app does: same stx
 * options, the real layouts, partials and components.
 */
export function renderView(view: string): Promise<string> {
  return renderTemplate(path.join(root, 'resources/views', `${view}.stx`), {
    options: {
      ...ui,
      root: path.join(root, 'resources'),
      componentsDir: path.join(root, 'resources/components'),
      layoutsDir: path.join(root, 'resources/views/layouts'),
      partialsDir: path.join(root, 'resources/partials'),
    } as never,
  })
}

/** Every value of an attribute whose name starts with `@` (an event binding). */
export function eventBindings(html: string): string[] {
  return [...html.matchAll(/\s@[\w.:-]+="([^"]*)"/g)].map(m => m[1]!)
}
