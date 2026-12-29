import { inspect } from 'node:util'
import { afterEach, describe, expect, expectTypeOf, it } from 'vitest'
import { setIdentityCommonConfig } from '../config'
import { IdentityCommonError } from '../identity-common-error'
import { errorMessageWithCause, IdentityError, type IdentityErrorOptions } from '../identity-error'
import type { CommonValidationCode, SchemaValidationCode, ValidationIssue, ValidationIssueOf } from '../validation'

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
    const error: IdentityCommonError = new IdentityCommonError('Invalid token', { issues: [expired] })

    expect(error.findIssue('expired')).toBe(expired)
    expect(error.findIssue('invalid_typ')).toBeUndefined()
  })

  it('finds the issue with one of a list of codes', () => {
    const error: IdentityCommonError = new IdentityCommonError('Invalid token', { issues: [expired] })

    expect(error.findIssue(['invalid_typ', 'expired'])).toBe(expired)
    expect(error.findIssue(['invalid_typ', 'not_yet_valid'])).toBeUndefined()
  })

  it('finds the issue at exactly a path, with any code without one', () => {
    const kid = {
      severity: 'error' as const,
      code: 'claim_value_mismatch' as const,
      path: ['kid'],
      message: 'kid',
      context: { expected: ['did:example:issuer'], actual: 'did:example:other' },
    }
    const crv = { severity: 'error' as const, code: 'invalid_value' as const, path: ['jwk', 'crv'], message: 'crv' }
    const error: IdentityCommonError = new IdentityCommonError('Invalid JWS', { issues: [kid, crv] })

    expect(error.findIssue(undefined, ['kid'])).toBe(kid)
    expect(error.findIssue('claim_value_mismatch', ['kid'])).toBe(kid)
    expect(error.findIssue(['invalid_type', 'invalid_value'], ['jwk', 'crv'])).toBe(crv)
    expect(error.findIssue('invalid_value', ['kid'])).toBeUndefined()
    expect(error.findIssue(undefined, ['jwk'])).toBeUndefined()
    expect(error.findIssue(undefined, [])).toBeUndefined()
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

describe('the issues of an IdentityError', () => {
  class PackageError extends IdentityError {}

  const issue: ValidationIssue = { severity: 'error', code: 'expired', path: ['exp'], message: 'The token expired' }

  it('has no issues when it is given none', () => {
    const error = new PackageError('The status list could not be fetched')

    expect(error.message).toBe('The status list could not be fetched')
    expect(error.issues).toEqual([])
  })

  it('lists the issues it is given in its message, and finds them by code', () => {
    const error = new PackageError('Invalid token', { issues: [issue], cause: 'the cause' })

    expect(error.message).toBe('Invalid token\n  - exp: The token expired (expired)')
    expect(error.findIssue('expired')).toBe(issue)
    expect(error.cause).toBe('the cause')
  })
})

describe('an IdentityError with a single issue', () => {
  type Issue = ValidationIssueOf<CommonValidationCode | SchemaValidationCode>
  class PackageError extends IdentityError<Issue> {}

  it('has the issue with the message of the error, an empty path and an error severity', () => {
    const cause = new Error('the callback failed')
    const error = new PackageError('The signature does not verify', {
      code: 'invalid_signature',
      context: { alg: 'ES256' },
      details: { kid: 'key-1' },
      cause,
    })

    expect(error.message).toBe('The signature does not verify')
    expect(error.issues).toEqual([
      {
        severity: 'error',
        code: 'invalid_signature',
        path: [],
        message: 'The signature does not verify',
        context: { alg: 'ES256' },
      },
    ])
    expect(error.details).toEqual({ kid: 'key-1' })
    expect(error.cause).toBe(cause)
  })

  it('lists the issue in its message when the issue has a message of its own', () => {
    const error = new PackageError('Invalid JWS', {
      code: 'invalid_format',
      path: ['signature'],
      message: 'not base64url',
      context: { format: 'base64url' },
    })

    expect(error.message).toBe('Invalid JWS\n  - signature: not base64url (invalid_format)')
    expect(error.findIssue('invalid_format')?.context.format).toBe('base64url')
  })

  it('keeps the severity and requirement it is given', () => {
    const error = new PackageError('m', { code: 'unsupported', severity: 'warning', requirement: 'REQ-1' })

    expect(error.issues).toEqual([
      { severity: 'warning', code: 'unsupported', path: [], message: 'm', requirement: 'REQ-1' },
    ])
  })

  // e.g. the `status` of `Oauth2ServerErrorResponseError`, which is not part of the issue
  it('only takes the fields of an issue into it', () => {
    const options = { code: 'invalid_argument', status: 400 } as IdentityErrorOptions<Issue>

    expect(new PackageError('m', options).issues).toEqual([
      { severity: 'error', code: 'invalid_argument', path: [], message: 'm' },
    ])
  })

  it('types the context by the code', () => {
    expectTypeOf<Extract<IdentityErrorOptions<Issue>, { code: 'invalid_format' }>['context']>().toEqualTypeOf<{
      format: string
    }>()
    expectTypeOf<Extract<IdentityErrorOptions<Issue>, { code: 'key_not_found' }>['context']>().toEqualTypeOf<
      { kid?: string } | undefined
    >()

    // @ts-expect-error `invalid_format` requires the format
    new PackageError('m', { code: 'invalid_format' })
    // @ts-expect-error the context of another code
    new PackageError('m', { code: 'invalid_signature', context: { format: 'jws' } })
    // @ts-expect-error a code that is not one of the error
    new PackageError('m', { code: 'not_a_code' })
    // @ts-expect-error either the issues or the fields of one
    new PackageError('m', { code: 'invalid_argument', issues: [] })
  })
})
