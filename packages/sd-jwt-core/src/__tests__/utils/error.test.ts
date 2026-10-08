import { JoseError, type JoseValidationIssue } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { ensureError, SdJwtError, type SdJwtValidationIssue } from '../../utils/error'

describe('Error tests', () => {
  test('Detail', () => {
    try {
      throw new SdJwtError('msg', { details: { info: 'details' } })
    } catch (e: unknown) {
      const exception = e as SdJwtError
      expect(exception.getFullMessage()).toEqual('SdJwtError: msg - {"info":"details"}')
    }
  })
  test('Code and cause', () => {
    const cause = new Error('underlying')
    const exception = new SdJwtError('msg', { verificationErrorCode: 'JWT_EXPIRED', cause })

    expect(exception.code).toBe('JWT_EXPIRED')
    expect(exception.verificationErrorCode).toBe('JWT_EXPIRED')
    expect(exception.cause).toBe(cause)
    expect(exception.details).toBeUndefined()
    expect(exception.getFullMessage()).toEqual('SdJwtError: msg ')
  })

  test('the code is that of the first error issue, or of its first failed time check', () => {
    const issue = (code: string, path: Array<string | number>) => ({ severity: 'error', code, path, message: code })
    const codeOf = (...issues: ReturnType<typeof issue>[]) =>
      new SdJwtError('msg', { issues: issues as SdJwtValidationIssue[] }).code

    expect(codeOf(issue('duplicate_digest', ['_sd']))).toBe('INVALID_SD_JWT')
    expect(codeOf(issue('claim_value_mismatch', ['aud']), issue('expired', ['exp']))).toBe('JWT_EXPIRED')
    expect(codeOf(issue('expired', ['iat']))).toBe('JWT_TOO_OLD')
    expect(codeOf(issue('not_yet_valid', ['kbJwt', 'nbf']))).toBe('KEY_BINDING_JWT_NOT_YET_VALID')
    expect(codeOf(issue('claim_value_mismatch', ['kbJwt', 'sd_hash']))).toBe('KEY_BINDING_SD_HASH_INVALID')
    expect(codeOf(issue('missing_value', ['kbJwt']))).toBe('KEY_BINDING_JWT_MISSING')
    expect(codeOf(issue('claim_value_mismatch', ['kbJwt', 'nonce']))).toBe('KEY_BINDING_SIGNATURE_INVALID')
    expect(codeOf(issue('invalid_format', ['kbJwt', 'payload']))).toBe('INVALID_JWT_FORMAT')
    expect(codeOf(issue('key_not_found', ['kid']))).toBe('INVALID_JWT_SIGNATURE')
    expect(codeOf(issue('claim_missing', ['vct']))).toBe('INVALID_VCT')
    expect(codeOf(issue('claim_missing', ['address', 'street']))).toBe('MISSING_REQUIRED_CLAIMS')
    expect(codeOf(issue('unavailable', []))).toBe('UNKNOWN_ERROR')
    expect(codeOf(issue('unavailable', ['typeMetadata']))).toBe('VCT_VERIFICATION_FAILED')
    expect(codeOf()).toBe('UNKNOWN_ERROR')
  })

  test('the code of an issue without a more specific code says whether @owf/jose reported it', () => {
    const issues: JoseValidationIssue[] = [
      { severity: 'error', code: 'invalid_type', path: ['exp'], message: 'm', context: { expected: 'number' } },
    ]

    expect(new SdJwtError('msg', { issues }).code).toBe('INVALID_SD_JWT')
    expect(new SdJwtError('msg', { issues, cause: new JoseError('msg', { issues }) }).code).toBe('INVALID_JWT_FORMAT')
  })

  test('the code of an error a verification callback threw is the code it was created with', () => {
    const thrownBy = (thrown: unknown) => {
      const joseError = new JoseError('msg', { code: 'invalid_signature', cause: thrown })
      return new SdJwtError('msg', { issues: joseError.issues, cause: joseError }).code
    }

    expect(thrownBy(new SdJwtError('untrusted', { verificationErrorCode: 'INVALID_ISSUER' }))).toBe('INVALID_ISSUER')
    expect(thrownBy(new SdJwtError('untrusted', { code: 'untrusted_signer' }))).toBe('UNKNOWN_ERROR')
    expect(thrownBy(new Error('unreachable'))).toBe('UNKNOWN_ERROR')
  })
})

describe('ensureError', () => {
  test('returns an Error as it is', () => {
    const error = new SdJwtError('msg')
    expect(ensureError(error)).toBe(error)
  })

  test('wraps a thrown string in an Error with that message', () => {
    expect(ensureError('failed')).toEqual(new Error('failed'))
  })

  test('wraps any other thrown value in an Error with the value as message', () => {
    expect(ensureError(42)).toEqual(new Error('42'))
  })
})
