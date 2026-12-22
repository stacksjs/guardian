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

/**
 * Markup with every tag written on one line: runs of whitespace between a tag's attributes
 * become one space. A formatter that wraps a long tag moves no attribute, so a test can look
 * for attributes in the order the template writes them however the tag is laid out.
 */
export function oneLineTags(html: string): string {
  return html.replace(/<[a-z][\w:-]*(?:"[^"]*"|'[^']*'|[^'">])*>/gi, tag =>
    tag.replace(/"[^"]*"|'[^']*'|\s+/g, token => /^\s/.test(token) ? ' ' : token).replace(/ >$/, '>'))
}

/** Every value of an attribute whose name starts with `@` (an event binding). */
export function eventBindings(html: string): string[] {
  return [...html.matchAll(/\s@[\w.:-]+="([^"]*)"/g)].map(m => m[1]!)
}

/**
 * The value a page hands its client script under `name`. stx puts what a page
 * passes to `defineClientPayload` in one JSON script tag, keyed by hash, and
 * declares each name as `var name = JSON.parse(payload["<key>"])`.
 */
export function clientValue(html: string, name: string): unknown {
  const tag = html.match(/<script\b[^>]*\bdata-stx-client-payload\b[^>]*>([\s\S]*?)<\/script>/)
  if (!tag)
    throw new Error('The page carries no client payload.')
  const payload = JSON.parse(tag[1]!) as Record<string, string>
  const binding = html.match(new RegExp(`\\b(?:const|let|var) ${name} = JSON\\.parse\\(.*?\\["([0-9a-f]+)"\\]\\)`))
  if (!binding)
    throw new Error(`The page hands its client script nothing named ${name}.`)
  const value = payload[binding[1]!]
  if (value === undefined)
    throw new Error(`The client payload holds no value for ${name}.`)
  return JSON.parse(value)
}
