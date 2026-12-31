import { expect } from 'vitest'
import { X509Error, type X509ValidationIssue } from '../x509-error'

/** Matches an `X509Error` with an issue of `code` at `path`, with the members of `context` when given. */
export const x509Issue = (code: X509ValidationIssue['code'], context?: object, path: Array<string | number> = []) =>
  expect.objectContaining({
    name: X509Error.name,
    issues: [expect.objectContaining({ code, path, ...(context && { context: expect.objectContaining(context) }) })],
  })
