import { inspect } from 'node:util'
import { afterEach, describe, expect, it } from 'vitest'
import { setIdentityCommonConfig } from '../config'
import { IdentityCommonError } from '../identity-common-error'
import { errorMessageWithCause, IdentityError } from '../identity-error'
import type { ValidationIssueOf } from '../validation'

/**
 * `IdentityError` sets the prototype from `new.target`, so that `instanceof` holds for every
 * subclass however deep. Setting a fixed prototype instead would overwrite the one `super()`
 * installed, and every subclass would have to set it again to repair that — which is what these
 * tests are here to keep from creeping back in.
 */
describe('IdentityError', () => {
  class Custom extends IdentityError {
    constructor(message: string) {
      super(message)
      this.name = 'Custom'
    }
  }

  class NestedCustom extends Custom {}
  class NestedCommon extends IdentityCommonError {}

  // Subclasses that leave the name to `IdentityError`, as most error classes in the repository do
  class Unnamed extends IdentityError {}
  class NestedUnnamed extends Unnamed {}

  it('can be caught as itself and as an Error', () => {
    const error = new IdentityError('something is off')

    expect(error).toBeInstanceOf(IdentityError)
    expect(error).toBeInstanceOf(Error)
  })

  it('can be caught as a subclass that does not set its own prototype', () => {
    const error = new Custom('something is off')

    expect(error).toBeInstanceOf(Custom)
    expect(error).toBeInstanceOf(IdentityError)
    expect(error).toBeInstanceOf(Error)
  })

  it('can be caught as a subclass of a subclass', () => {
    expect(new NestedCustom('something is off')).toBeInstanceOf(NestedCustom)
    expect(new NestedCustom('something is off')).toBeInstanceOf(Custom)

    expect(new NestedCommon('something is off')).toBeInstanceOf(NestedCommon)
    expect(new NestedCommon('something is off')).toBeInstanceOf(IdentityCommonError)
    expect(new NestedCommon('something is off')).toBeInstanceOf(IdentityError)
  })

  it('is named after the class it is', () => {
    expect(new IdentityError('x').name).toBe('IdentityError')
    expect(new IdentityCommonError('x').name).toBe('IdentityCommonError')
    expect(new Custom('x').name).toBe('Custom')
  })

  it('names a subclass that does not set a name after that subclass', () => {
    expect(new Unnamed('x').name).toBe('Unnamed')
  })

  it('names a subclass of such a subclass after the class that was constructed', () => {
    expect(new NestedUnnamed('x').name).toBe('NestedUnnamed')
  })

  it('keeps the name a class sets itself for a subclass of it that sets none', () => {
    expect(new NestedCustom('x').name).toBe('Custom')
  })

  it('reports the name of a subclass that does not set one in the full message', () => {
    expect(new Unnamed('something is off', { details: { claim: 'iss' } }).getFullMessage()).toBe(
      'Unnamed: something is off - {"claim":"iss"}'
    )
  })

  it('keeps the details and reports them in the full message', () => {
    const error = new IdentityCommonError('something is off', { details: { claim: 'iss' } })

    expect(error.details).toEqual({ claim: 'iss' })
    expect(error.getFullMessage()).toBe('IdentityCommonError: something is off - {"claim":"iss"}')
  })

  const expired: ValidationIssueOf<'expired'> = {
    severity: 'error',
    code: 'expired',
    path: ['exp'],
    message: 'The token has expired',
    context: { expiredAt: new Date(0) },
  }

  it('lists the errors among its issues in the message, and keeps its cause', () => {
    const cause = new Error('clock skew')
    const error = new IdentityError('Invalid token', { issues: [expired], cause })

    expect(error.message).toBe('Invalid token\n  - exp: The token has expired (expired)')
    expect(error.issues).toEqual([expired])
    expect(error.cause).toBe(cause)
  })

  it('finds the issue with a code', () => {
    const error = new IdentityCommonError('Invalid token', { issues: [expired] })

    expect(error.findIssue('expired')).toBe(expired)
    expect(error.findIssue('invalid_typ')).toBeUndefined()
  })

  describe('sensitive values', () => {
    afterEach(() => setIdentityCommonConfig({ includeSensitiveErrorDetails: false }))

    it('keeps them out of the message and the serialized error, but on the error', () => {
      const error = new IdentityError('state does not match', { sensitive: { expected: 'secret-state' } })

      expect(error.message).toBe('state does not match')
      expect(error.sensitive).toEqual({ expected: 'secret-state' })
      expect(JSON.stringify(error)).not.toContain('secret-state')
      expect(inspect(error)).not.toContain('secret-state')
    })

    it('adds them to the message when sensitive error details are enabled', () => {
      setIdentityCommonConfig({ includeSensitiveErrorDetails: true })

      const error = new IdentityError('state does not match', { sensitive: { expected: 'secret-state' } })

      expect(error.message).toBe('state does not match {"expected":"secret-state"}')
    })
  })
})

describe('errorMessageWithCause', () => {
  it('adds the message of the cause, which Node.js fetch puts the reason in', () => {
    const error = Object.assign(new TypeError('fetch failed'), {
      cause: new Error('getaddrinfo ENOTFOUND example.com'),
    })

    expect(errorMessageWithCause(error)).toBe('fetch failed (getaddrinfo ENOTFOUND example.com)')
  })

  it('is the message of an error without a cause, and the string of a thrown value that is not an error', () => {
    expect(errorMessageWithCause(new Error('timed out'))).toBe('timed out')
    expect(errorMessageWithCause('timed out')).toBe('timed out')
  })
})
