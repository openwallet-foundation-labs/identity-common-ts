import { expect } from 'vitest'
import { TrustedListError } from '../trusted-list-error'

/** Matches a `TrustedListError` with an issue of `code`, with the members of `context` when given. */
export const trustedListIssue = (code: TrustedListError['issues'][number]['code'], context?: object) =>
  expect.objectContaining({
    name: TrustedListError.name,
    issues: [expect.objectContaining({ code, ...(context && { context: expect.objectContaining(context) }) })],
  })
