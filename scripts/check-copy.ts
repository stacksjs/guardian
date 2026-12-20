#!/usr/bin/env bun
/**
 * CI copy and STX hygiene guard (P10.16).
 *
 * Enforces Guardian's rules for what users read and what templates run:
 *   1. No em-dash (U+2014), and no en-dash (U+2013) used as a separator between words, in any
 *      source that holds user-visible text: templates, the app, routes, locales and packages.
 *      An en-dash in a range such as 1-5 written with one is allowed.
 *   2. No `var`, `document.*` or `window.*` inside STX `<script>` blocks.
 *   3. No hand-drawn `<svg>` in a template: icons are Iconify classes (`i-hugeicons-*`). The
 *      Guardian mark, which no icon set has, is drawn once, in resources/components/GuardianMark.stx.
 *   4. No raw `{!! !!}` output in a template except the uses listed below, each with the reason
 *      it cannot carry markup from a request.
 * Every finding names its file and line.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

const root = path.resolve(import.meta.dir, '..')
const SCAN_ROOTS = ['resources', 'app', 'routes', 'locales', 'packages/core/src', 'packages/cli/src']
const SKIP_DIRS = new Set(['node_modules', 'assets'])
const EXTENSIONS = /\.(?:stx|ts|ya?ml)$/

/** The one template allowed to draw an SVG. */
const SVG_ALLOWED = new Set(['resources/components/GuardianMark.stx'])

/** Raw output that is allowed, by file and expression, with why it cannot carry request markup. */
const RAW_OUTPUT_ALLOWED: Record<string, { expression: string, reason: string }[]> = {
  'resources/partials/head.stx': [
    { expression: 'structuredData', reason: 'JSON built in the page from its own values, with every < escaped' },
  ],
  'resources/views/dashboard/waf.stx': [
    { expression: 'page.sharedConsole.tokensCss', reason: 'zig-waf console CSS, vendored and digest-checked' },
    { expression: 'page.sharedConsole.fleetOverviewHtml', reason: 'HTML rendered by the escaping FleetOverview template' },
  ],
  'resources/emails/order-confirmation.stx': [
    { expression: 'itemRows', reason: 'rows the sending code renders from the order, the scaffold email\'s contract' },
  ],
}

function walk(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir))
    return out
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory()) {
      if (!SKIP_DIRS.has(entry.name))
        walk(full, out)
    }
    else if (EXTENSIONS.test(entry.name)) {
      out.push(full)
    }
  }
  return out
}

/** The 1-based line of `offset` in `content`. */
function lineAt(content: string, offset: number): number {
  return content.slice(0, offset).split('\n').length
}

export function checkFile(rel: string, content: string): string[] {
  const failures: string[] = []
  const lines = content.split('\n')

  lines.forEach((line, i) => {
    if (line.includes('\u2014'))
      failures.push(`${rel}:${i + 1}: em-dash; use a comma, a colon or two sentences`)
    if (/(?:^|\s)\u2013(?:\s|$)/.test(line))
      failures.push(`${rel}:${i + 1}: en-dash used as a separator; use a comma, a colon or two sentences`)
  })

  if (!rel.endsWith('.stx'))
    return failures

  for (const match of content.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    const start = match.index! + match[0].indexOf(match[1] ?? '')
    const block = match[1] ?? ''
    for (const global of block.matchAll(/\b(?:document|window)\./g))
      failures.push(`${rel}:${lineAt(content, start + global.index!)}: ${global[0]} inside an STX <script> block; use signals and composables`)
    for (const declaration of block.matchAll(/\bvar\s+/g))
      failures.push(`${rel}:${lineAt(content, start + declaration.index!)}: \`var\` declaration inside an STX <script> block`)
  }

  if (!SVG_ALLOWED.has(rel)) {
    for (const svg of content.matchAll(/<svg\b/g))
      failures.push(`${rel}:${lineAt(content, svg.index!)}: hand-drawn <svg>; use an Iconify class such as i-hugeicons-*, or <GuardianMark /> for the logo`)
  }

  const allowed = RAW_OUTPUT_ALLOWED[rel] ?? []
  for (const raw of content.matchAll(/\{!!\s*([\s\S]*?)\s*!!\}/g)) {
    if (!allowed.some(entry => entry.expression === raw[1]))
      failures.push(`${rel}:${lineAt(content, raw.index!)}: raw output {!! ${raw[1]} !!}; use {{ }}, or add it to RAW_OUTPUT_ALLOWED with why it cannot carry request markup`)
  }

  return failures
}

if (import.meta.main) {
  const failures: string[] = []
  for (const base of SCAN_ROOTS) {
    for (const file of walk(path.join(root, base)))
      failures.push(...checkFile(path.relative(root, file), fs.readFileSync(file, 'utf8')))
  }

  if (failures.length > 0) {
    console.error('Copy and STX hygiene check failed:')
    for (const f of failures)
      console.error(`  - ${f}`)
    process.exit(1)
  }

  console.log('Copy and STX hygiene check passed (no em-dashes or separator en-dashes, no forbidden STX globals, no hand-drawn SVG, no unlisted raw output).')
}
