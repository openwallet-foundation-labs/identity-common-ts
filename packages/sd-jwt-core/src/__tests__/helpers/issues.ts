import { expect } from 'vitest'
import type { SdJwtValidationIssue } from '../../utils'

/** Matches an `SdJwtError` with an issue of `code` at `path`, with the members of `context` when given. */
export const validationIssue = (path: Array<string | number>, code: SdJwtValidationIssue['code'], context?: object) =>
  expect.objectContaining({
    name: 'SdJwtError',
    issues: expect.arrayContaining([
      expect.objectContaining({ code, path, ...(context && { context: expect.objectContaining(context) }) }),
    ]),
  })

/** Matches an `SdJwtError` with an issue of `code` at `claim`. */
export const claimIssue = (claim: string, code: SdJwtValidationIssue['code']) => validationIssue([claim], code)
