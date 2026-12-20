import { describe, expect, it } from 'bun:test'
import { hostName } from '../../app/Guardian/host-labels'

describe('hostName', () => {
  const labels = new Map([[7, { name: 'web-1', platform: 'linux' }]])

  it('names an enrolled host', () => {
    expect(hostName(labels, 7)).toBe('web-1')
  })

  it('names a host that has since been removed by the id its rows still carry', () => {
    expect(hostName(labels, 8)).toBe('host-8')
  })
})
