import type { SdJwtValidationIssue } from '@sd-jwt/core'
import { expect } from 'vitest'

/** Matches an `SdJwtError` with an issue of `code` at `path`, with the members of `context` when given. */
export const sdJwtIssue = (path: Array<string | number>, code: SdJwtValidationIssue['code'], context?: object) =>
  expect.objectContaining({
    name: 'SdJwtError',
    issues: expect.arrayContaining([
      expect.objectContaining({ code, path, ...(context && { context: expect.objectContaining(context) }) }),
    ]),
  })
