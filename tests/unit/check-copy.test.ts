import { describe, expect, it } from 'bun:test'
import { checkFile } from '../../scripts/check-copy'

describe('the copy and STX hygiene check', () => {
  it('names the line of each dash it refuses, and leaves an en-dash in a range alone', () => {
    expect(checkFile('app/a.ts', 'one\nconst a = \'safe \u2014 or not\'')).toEqual(['app/a.ts:2: em-dash; use a comma, a colon or two sentences'])
    expect(checkFile('resources/views/hosts.stx', '<title>Hosts \u2013 Guardian</title>')).toHaveLength(1)
    expect(checkFile('resources/views/hosts.stx', '<p>range: 1\u20135 hosts</p>')).toEqual([])
  })

  it('finds browser globals and var in a template script, at their own lines', () => {
    const template = '<script client>\nconst a = 1\nwindow.alert(a)\nvar b = 2\n</script>\n<p>window.open is fine in prose</p>'
    expect(checkFile('resources/views/x.stx', template)).toEqual([
      'resources/views/x.stx:3: window. inside an STX <script> block; use signals and composables',
      'resources/views/x.stx:4: `var` declaration inside an STX <script> block',
    ])
  })

  it('refuses a hand-drawn SVG anywhere but the Guardian mark', () => {
    const svg = '<p>x</p>\n<svg viewBox="0 0 24 24"><path d="M0 0"/></svg>'
    expect(checkFile('resources/views/index.stx', svg)).toEqual([
      'resources/views/index.stx:2: hand-drawn <svg>; use an Iconify class such as i-hugeicons-*, or <GuardianMark /> for the logo',
    ])
    expect(checkFile('resources/components/GuardianMark.stx', svg)).toEqual([])
    expect(checkFile('app/Guardian/report.ts', 'const s = \'<svg>\'')).toEqual([])
  })

  it('allows only the listed raw output, in the file it is listed for', () => {
    expect(checkFile('resources/views/dashboard/waf.stx', '<style>{!! page.sharedConsole.tokensCss !!}</style>')).toEqual([])
    expect(checkFile('resources/views/dashboard/hosts.stx', '<div>{!! page.sharedConsole.tokensCss !!}</div>')).toHaveLength(1)
    expect(checkFile('resources/views/dashboard/waf.stx', '<div>{!! host.name !!}</div>')).toHaveLength(1)
  })
})
