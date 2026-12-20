import { describe, expect, it } from 'bun:test'
import { FeedError, GuardianApiClient, GuardianApiError, updateFeed } from '../src/index'

/** A server that accepts the request and never answers, until the caller gives up. */
function neverAnswers(input: string | URL | Request, init?: RequestInit): Promise<Response> {
  return new Promise((_resolve, reject) => {
    init?.signal?.addEventListener('abort', () => reject(init.signal?.reason), { once: true })
  })
}

describe('network timeouts', () => {
  it('gives up on an API request that never answers', async () => {
    const api = new GuardianApiClient({ baseUrl: 'http://guardian.test', credential: 'gdh_test', fetchImpl: neverAnswers as typeof fetch, timeoutMs: 50 })
    const started = Date.now()
    const error = await api.heartbeat({}).catch(e => e)
    expect(error).toBeInstanceOf(GuardianApiError)
    expect(error.message).toContain('timed out after 50 ms')
    expect(Date.now() - started).toBeLessThan(2000)
  })

  it('gives up on a feed update that never answers', async () => {
    const error = await updateFeed({
      server: 'http://guardian.test',
      credential: 'gdh_test',
      kind: 'rules',
      publicKey: '00'.repeat(32),
      installPath: '/nonexistent/rules.zavrules',
      fetch: neverAnswers,
      timeoutMs: 50,
    }).catch(e => e)
    expect(error).toBeInstanceOf(FeedError)
    expect(error.message).toContain('timed out after 50 ms')
  })
})
