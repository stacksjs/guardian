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

  it('gives the reason an HttpError carries, not its status name', async () => {
    answer(422, '{"error":"Unprocessable Entity","message":"paths must be an array","status":422}')
    expect((await failure()).message).toBe('paths must be an array')
  })

  it('echoes the CSRF cookie on a change, and not on a read', async () => {
    const page = globalThis as { document?: { cookie: string } }
    page.document = { cookie: 'auth-token=x; X-CSRF-Token=t0ken' }
    try {
      const sent: Array<{ method: string, csrf: string | null }> = []
      globalThis.fetch = (async (_url: string, init: RequestInit) => {
        sent.push({ method: String(init.method ?? 'GET'), csrf: new Headers(init.headers).get('X-CSRF-Token') })
        return new Response('{}', { status: 200 })
      }) as unknown as typeof fetch
      await operatorApi('/api/operator/x')
      await operatorApi('/api/operator/x', { method: 'POST', json: {} })
      expect(sent).toEqual([{ method: 'GET', csrf: null }, { method: 'POST', csrf: 't0ken' }])
    }
    finally {
      delete page.document
    }
  })

  it('refreshes an expired CSRF token once and sends the change again', async () => {
    const calls: string[] = []
    let refused = 1
    globalThis.fetch = (async (url: string, init: RequestInit) => {
      calls.push(`${init.method ?? 'GET'} ${url}`)
      if (url === '/')
        return new Response(null, { status: 200 })
      if (refused-- > 0)
        return new Response('{"error":"Forbidden","message":"CSRF token mismatch"}', { status: 403 })
      return new Response('{"ok":true}', { status: 200 })
    }) as unknown as typeof fetch
    expect(await operatorApi('/api/operator/x', { method: 'POST', json: {} })).toEqual({ ok: true })
    expect(calls).toEqual(['POST /api/operator/x', 'HEAD /', 'POST /api/operator/x'])

    refused = 5
    calls.length = 0
    try {
      await operatorApi('/api/operator/x', { method: 'POST', json: {} })
      throw new Error('expected the call to fail')
    }
    catch (err) {
      expect((err as OperatorApiError).message).toBe('This page was open too long to send changes safely. Reload it and try again.')
    }
    expect(calls).toEqual(['POST /api/operator/x', 'HEAD /', 'POST /api/operator/x'])
  })

  it('shows a caught error\'s message, or the fallback', () => {
    expect(errorText(new OperatorApiError('nope', 400), 'fallback')).toBe('nope')
    expect(errorText('thrown string', 'fallback')).toBe('fallback')
  })
})
