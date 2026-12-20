import { afterAll, describe, expect, it } from 'bun:test'
import { clientAddress, registerPeerSource, trustedProxies } from '@stacksjs/router'
import { TRUSTED_PROXIES_DEFAULT, trustedProxiesFrom } from '../../config/security'

describe('whose forwarding headers Guardian believes', () => {
  let peer = '10.0.0.5'
  registerPeerSource({ requestIP: () => ({ address: peer }) })
  afterAll(() => registerPeerSource(undefined))

  const forwarded = () => new Request('http://guardian.test/api/hosts/enrol', { headers: { 'X-Forwarded-For': '203.0.113.9' } })

  it('trusts this machine only, unless TRUSTED_PROXIES lists more', () => {
    expect(trustedProxies()).toEqual(TRUSTED_PROXIES_DEFAULT)
    expect(trustedProxiesFrom(' 10.1.0.0/16 , 192.0.2.10 ')).toEqual(['10.1.0.0/16', '192.0.2.10'])
    expect(trustedProxiesFrom('')).toEqual(TRUSTED_PROXIES_DEFAULT)
  })

  it('takes a neighbour on the private network at its own address, whatever it forwards', () => {
    peer = '10.0.0.5'
    expect(clientAddress(forwarded())).toBe('10.0.0.5')
  })

  it('believes a reverse proxy on this machine', () => {
    peer = '127.0.0.1'
    expect(clientAddress(forwarded())).toBe('203.0.113.9')
  })
})
