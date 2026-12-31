import { IdentityError } from '@owf/identity-common'
import { describe, expect, it } from 'vitest'
import * as eudiTl from '../index'
import { parseTrustedList, TrustedListError, verifyTrustedListSignature } from '../index'
import { trustedListIssue } from './context.mjs'
import { UNSIGNED_TSL_XML } from './fixtures.mjs'

describe('trusted list errors', () => {
  it('rejects a document that is not a trusted list with an invalid_format issue', () => {
    const parse = () => parseTrustedList('<root/>')

    expect(parse).toThrow(trustedListIssue('invalid_format', { format: 'xml' }))
    expect(parse).toThrow(IdentityError)
  })

  it('rejects XML that is not well-formed with an invalid_format issue', async () => {
    expect(() => parseTrustedList('<root>')).toThrow(trustedListIssue('invalid_format', { format: 'xml' }))
    await expect(verifyTrustedListSignature('not xml')).rejects.toThrow(
      trustedListIssue('invalid_format', { format: 'xml' })
    )
  })

  it('rejects an unsigned trusted list with a missing_value issue', async () => {
    await expect(verifyTrustedListSignature(UNSIGNED_TSL_XML)).rejects.toThrow(
      trustedListIssue('missing_value', { expected: 'ds:Signature' })
    )
  })

  it('has TrustedListError as its only error class', () => {
    expect(Object.keys(eudiTl).filter((name) => name.endsWith('Error'))).toEqual(['TrustedListError'])
  })

  it('names a subclass that does not set a name after that subclass', () => {
    class TrustedListExpiredError extends TrustedListError {}

    expect(new TrustedListExpiredError('the list expired').name).toBe('TrustedListExpiredError')
  })

  it('keeps the cause', () => {
    const cause = new Error('xmldsig failure')

    expect(
      new TrustedListError('the signature could not be verified', { code: 'invalid_signature', cause }).cause
    ).toBe(cause)
  })
})
