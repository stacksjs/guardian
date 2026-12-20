import { describe, expect, it } from 'bun:test'
import { exclusionImpact, type WafExclusionSample } from '../../resources/functions/waf-exclusion'

const samples: WafExclusionSample[] = [
  { site: 'shop.example', ruleId: 941100, path: '/editor', action: 'logged' },
  { site: 'shop.example', ruleId: 941100, path: '/editor', action: 'blocked' },
  { site: 'shop.example', ruleId: 941100, path: '/admin', action: 'blocked' },
  { site: 'shop.example', ruleId: 942100, path: '/editor', action: 'blocked' },
  { site: 'shop.example', ruleId: null, path: '/editor', action: 'logged' },
  { site: 'blog.example', ruleId: 941100, path: '/editor', action: 'blocked' },
]

describe('the impact of an exclusion not yet recorded', () => {
  it('waits for a site and a rule', () => {
    expect(exclusionImpact(samples, { site: ' ', ruleId: '941100', pathPattern: '' })).toEqual({ status: 'incomplete' })
    expect(exclusionImpact(samples, { site: 'shop.example', ruleId: '', pathPattern: '' })).toEqual({ status: 'incomplete' })
  })

  it('counts only its own site, its own rule, and the paths its pattern matches', () => {
    expect(exclusionImpact(samples, { site: 'shop.example', ruleId: '941100', pathPattern: '' })).toEqual({ status: 'ready', siteEvents: 5, matched: 3, blocked: 2 })
    expect(exclusionImpact(samples, { site: 'shop.example', ruleId: '941100', pathPattern: '^/editor$' })).toEqual({ status: 'ready', siteEvents: 5, matched: 2, blocked: 1 })
    expect(exclusionImpact(samples, { site: 'quiet.example', ruleId: '941100', pathPattern: '' })).toEqual({ status: 'ready', siteEvents: 0, matched: 0, blocked: 0 })
  })

  it('says why the server would refuse it, as the server would', () => {
    expect(exclusionImpact(samples, { site: 'shop.example', ruleId: '-4', pathPattern: '' })).toMatchObject({ status: 'invalid' })
    expect(exclusionImpact(samples, { site: 'shop.example', ruleId: '941100', pathPattern: '(a+)+$' })).toMatchObject({ status: 'invalid', reason: expect.stringContaining('not a safe regular expression') })
    expect(exclusionImpact(samples, { site: 'shop.example', ruleId: '941100', pathPattern: '[unclosed' })).toMatchObject({ status: 'invalid' })
  })
})
