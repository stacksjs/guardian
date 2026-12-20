import { afterEach, describe, expect, it } from 'bun:test'
import { OperatorApiError, errorText, operatorApi } from '../../resources/functions/operator-api'

const realFetch = globalThis.fetch
afterEach(() => {
  globalThis.fetch = realFetch
})

function answer(status: number, body: string, seen?: (url: string, init: RequestInit) => void): void {
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    seen?.(url, init)
    return new Response(body, { status })
  }) as unknown as typeof fetch
}

async function failure(path = '/api/operator/x'): Promise<OperatorApiError> {
  try {
    await operatorApi(path)
  }
  catch (err) {
    return err as OperatorApiError
  }
  throw new Error('expected the call to fail')
}

describe('the dashboard\'s operator API client', () => {
  it('sends JSON and returns the parsed answer', async () => {
    let sent: RequestInit = {}
    answer(200, '{"queued":2}', (_url, init) => { sent = init })
    expect(await operatorApi('/api/operator/x', { method: 'POST', json: { ids: [1] } })).toEqual({ queued: 2 })
    expect(sent.body).toBe('{"ids":[1]}')
    expect(new Headers(sent.headers).get('Content-Type')).toBe('application/json')
    expect(new Headers(sent.headers).get('Accept')).toBe('application/json')
  })

  it('checks the status before the body, and gives the server\'s own message', async () => {
    answer(422, '{"error":"reason is required"}')
    expect(await failure()).toMatchObject({ status: 422, message: 'reason is required' })
    answer(500, '<html>Internal Server Error</html>')
    expect(await failure()).toMatchObject({ status: 500, message: 'The request failed (500).' })
  })

  it('names the failures an operator can act on', async () => {
    answer(401, '')
    expect((await failure()).message).toBe('Your session has ended. Sign in again to continue.')
    answer(403, '')
    expect((await failure()).message).toBe('Your role does not allow this.')
    answer(429, '')
    expect((await failure()).message).toBe('Too many requests. Wait a moment and try again.')
    globalThis.fetch = (async () => { throw new TypeError('Failed to fetch') }) as unknown as typeof fetch
    expect(await failure()).toMatchObject({ status: 0, message: 'Guardian could not be reached. Check the connection and try again.' })
  })

  it('refuses a success that is not JSON, and accepts an empty one', async () => {
    answer(200, '<html>login</html>')
    expect((await failure()).message).toBe('Guardian answered with something other than JSON.')
    answer(204, '')
    expect(await operatorApi('/api/operator/x')).toBeNull()
  })

  it('shows a caught error\'s message, or the fallback', () => {
    expect(errorText(new OperatorApiError('nope', 400), 'fallback')).toBe('nope')
    expect(errorText('thrown string', 'fallback')).toBe('fallback')
  })
})
