import { expect } from 'vitest'
import { CryptoError, type CryptoValidationIssue } from '../crypto-error'

/** Matches a `CryptoError` with an issue of `code`, with the members of `context` when given. */
export const cryptoIssue = (code: CryptoValidationIssue['code'], context?: object) =>
  expect.objectContaining({
    name: CryptoError.name,
    issues: [expect.objectContaining({ code, ...(context && { context: expect.objectContaining(context) }) })],
  })
