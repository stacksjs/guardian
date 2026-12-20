import { describe, expect, it } from 'bun:test'
import { idParam, textField } from '../../app/Guardian/route-params'

function refusal(run: () => unknown): { status?: number, message: string } {
  try {
    run()
  }
  catch (error) {
    return error as { status?: number, message: string }
  }
  throw new Error('expected a refusal')
}

describe('request input', () => {
  it('reads a path id only as the whole number it is written as', () => {
    expect(idParam({ params: { id: '42' } }, 'Host')).toBe(42)
    for (const id of ['0', '1e3', '0x10', '1.5', '-1', ''])
      expect(refusal(() => idParam({ params: { id } }, 'Host')).status).toBe(404)
  })

  it('reads a text field as text, leaves an absent one absent, and refuses any other type', () => {
    expect(textField({ reason: 'Bastion host' }, 'reason')).toBe('Bastion host')
    expect(textField({}, 'reason')).toBeUndefined()
    expect(textField({ reason: null }, 'reason')).toBeUndefined()
    // String() would have stored "[object Object]" or "42" as the reason.
    for (const reason of [{ text: 'x' }, ['x'], 42, true]) {
      const refused = refusal(() => textField({ reason }, 'reason'))
      expect(refused.status).toBe(422)
      expect(refused.message).toBe('reason must be text.')
    }
  })
})
