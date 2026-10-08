import type { StatusListValidationIssue } from '@owf/token-status-list'
import type { SdJwtValidationIssue } from '@sd-jwt/core'
import { expect } from 'vitest'

/** Matches an error of the class `name` with an issue of `code` at `path`, with the members of `context` when given. */
const errorWithIssue = (name: string, path: Array<string | number>, code: string, context?: object) =>
  expect.objectContaining({
    name,
    issues: expect.arrayContaining([
      expect.objectContaining({ code, path, ...(context && { context: expect.objectContaining(context) }) }),
    ]),
  })

/** Matches an `SdJwtError` with an issue of `code` at `path`, with the members of `context` when given. */
export const sdJwtIssue = (path: Array<string | number>, code: SdJwtValidationIssue['code'], context?: object) =>
  errorWithIssue('SdJwtError', path, code, context)

/** Matches a `StatusListError` with an issue of `code` at `path`, with the members of `context` when given. */
export const statusListIssue = (
  path: Array<string | number>,
  code: StatusListValidationIssue['code'],
  context?: object
) => errorWithIssue('StatusListError', path, code, context)
