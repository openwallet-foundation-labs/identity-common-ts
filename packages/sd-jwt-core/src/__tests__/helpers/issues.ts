import type { JoseValidationIssue } from '@owf/jose'
import { expect } from 'vitest'

/** Matches a validation error with an issue of `code` at `path`. */
export const validationIssue = (path: Array<string | number>, code: JoseValidationIssue['code']) =>
  expect.objectContaining({ issues: expect.arrayContaining([expect.objectContaining({ code, path })]) })

/** Matches a validation error with an issue of `code` at `claim`. */
export const claimIssue = (claim: string, code: JoseValidationIssue['code']) => validationIssue([claim], code)
