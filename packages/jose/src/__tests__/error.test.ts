import { IdentityError } from '@owf/identity-common'
import { describe, expect, it } from 'vitest'
import { JoseError, type JoseValidationIssue } from '../error'
import * as jose from '../index'

describe('errors', () => {
  it('can be caught as a JoseError and as an IdentityError', () => {
    const error = new JoseError('something is off', { code: 'invalid_format', context: { format: 'jws' } })

    expect(error).toBeInstanceOf(JoseError)
    expect(error).toBeInstanceOf(IdentityError)
    expect(error).toBeInstanceOf(Error)
  })

  it('is named after the class it is', () => {
    expect(new JoseError('expired').name).toBe('JoseError')
  })

  it('reports a structure that does not validate as a JoseError with its issues', () => {
    const issue: JoseValidationIssue = {
      severity: 'error',
      code: 'invalid_typ',
      path: ['typ'],
      message: 'typ must be kb+jwt',
      context: { expected: ['kb+jwt'], actual: 'JWT' },
    }
    const error = new JoseError('Invalid JWS protected header', { issues: [issue] })

    expect(error).toBeInstanceOf(JoseError)
    expect(error).toBeInstanceOf(IdentityError)
    expect(error.issues).toEqual([issue])
    expect(error.message).toBe('Invalid JWS protected header\n  - typ: typ must be kb+jwt (invalid_typ)')
  })

  it('finds the issue of a claim that does not verify by its code, typed by the code', () => {
    const expiredAt = new Date(0)
    const error = new JoseError('The token is expired', {
      issues: [
        { severity: 'error', code: 'invalid_typ', path: ['typ'], message: 'typ', context: { expected: [], actual: 1 } },
        { severity: 'error', code: 'expired', path: ['exp'], message: 'expired', context: { expiredAt } },
      ],
    })

    expect(error.findIssue('expired')?.context.expiredAt).toBe(expiredAt)
    expect(error.findIssue('claim_value_mismatch')).toBeUndefined()
  })

  it('keeps the cause', () => {
    const cause = new Error('the actual failure')

    expect(new JoseError('wrapped', { code: 'invalid_signature', cause }).cause).toBe(cause)
  })

  // The code says what failed, so the package has no class per kind of failure
  it('is the only error class of the package', () => {
    expect(Object.keys(jose).filter((name) => name.endsWith('Error'))).toEqual(['JoseError'])
  })
})
