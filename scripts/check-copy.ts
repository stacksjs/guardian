#!/usr/bin/env bun
/**
 * CI copy and STX hygiene guard (P10.16).
 *
 * Enforces two non-negotiable Guardian rules across all user-visible templates and CLI outputs:
 *   1. Zero em-dashes (`\u2014`) in any user-visible string.
 *   2. Zero `var`, `document.*`, or `window.*` inside STX `<script>` blocks.
 */
import * as fs from 'node:fs'
import * as path from 'node:path'
import process from 'node:process'

const root = path.resolve(import.meta.dir, '..')
const SCAN_ROOTS = [
  path.join(root, 'resources'),
  path.join(root, 'packages', 'cli', 'src'),
  path.join(root, 'app', 'Commands'),
]

function walk(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir))
    return out
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name)
    if (entry.isDirectory())
      walk(full, out)
    else if (/\.(?:stx|ts)$/.test(entry.name))
      out.push(full)
  }
  return out
}

const failures: string[] = []

for (const base of SCAN_ROOTS) {
  for (const file of walk(base)) {
    const rel = path.relative(root, file)
    const content = fs.readFileSync(file, 'utf8')
    const lines = content.split('\n')

    for (let i = 0; i < lines.length; i++) {
      if (lines[i]!.includes('\u2014'))
        failures.push(`${rel}:${i + 1}: em-dash found in user-visible source`)
    }

    if (file.endsWith('.stx')) {
      const scriptBlocks = content.matchAll(/<script[^>]*>([\s\S]*?)<\/script>/gi)
      for (const match of scriptBlocks) {
        const block = match[1] ?? ''
        if (/\b(?:document|window)\./.test(block))
          failures.push(`${rel}: forbidden document.* or window.* inside STX <script> block`)
        if (/\bvar\s+/.test(block))
          failures.push(`${rel}: forbidden \`var\` declaration inside STX <script> block`)
      }
    }
  }
}

if (failures.length > 0) {
  console.error('Copy and STX hygiene check failed:')
  for (const f of failures)
    console.error(`  - ${f}`)
  process.exit(1)
}

console.log('Copy and STX hygiene check passed (0 em-dashes, 0 forbidden STX globals).')
