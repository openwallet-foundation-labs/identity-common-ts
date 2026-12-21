import { IdentityError } from '@owf/identity-common'
import { describe, expect, it } from 'vitest'
import { CoseError } from '../cose/error'
import * as cose from '../index'

describe('cose errors', () => {
  it('can be caught as a CoseError and as an IdentityError', () => {
    const error = new CoseError('unable to decode', { code: 'invalid_format', context: { format: 'cbor' } })

    expect(error).toBeInstanceOf(CoseError)
    expect(error).toBeInstanceOf(IdentityError)
    expect(error).toBeInstanceOf(Error)
  })

  it('is named after the class it is', () => {
    expect(new CoseError('the token is not signed', { code: 'missing_value', context: { expected: 'tag' } }).name).toBe(
      'CoseError'
    )
  })

  it('finds its issue by the code, typed by the code', () => {
    const error = new CoseError('unable to decode', { code: 'invalid_format', context: { format: 'cbor' } })

    expect(error.findIssue('invalid_format')?.context.format).toBe('cbor')
    expect(error.findIssue('invalid_signature')).toBeUndefined()
  })

  it('keeps the cause and the details', () => {
    const cause = new Error('the actual failure')
    const error = new CoseError('wrapped', { code: 'invalid_signature', cause, details: { claim: 'exp' } })

    expect(error.cause).toBe(cause)
    expect(error.details).toEqual({ claim: 'exp' })
    expect(error.getFullMessage()).toBe('CoseError: wrapped - {"claim":"exp"}')
  })

  // The code says what failed, so the package has no class per kind of failure, for COSE nor for CBOR
  it('is the only error class of the package', () => {
    expect(Object.keys(cose).filter((name) => name.endsWith('Error'))).toEqual(['CoseError'])
  })
})
