import { addValidationIssue, zBase64Url } from '@owf/identity-common'
import z from 'zod'

/**
 * A StringOrURI: a string value that is compared as a case-sensitive string, and that must be a URI
 * whenever it contains a `:`.
 *
 * The URI form is not enforced: OpenID4VP client identifiers such as `x509_san_dns:example.com`
 * are used as `iss` and `aud`, but `_` is not allowed in a URI scheme (RFC 3986 section 3.1).
 *
 * @see https://www.rfc-editor.org/rfc/rfc7519#section-2
 */
export const zStringOrUri = z.string({
  error: `Expected a StringOrURI: a string, which must be a URI when it contains a ':'`,
})

export interface CompactSerializationOptions {
  partCount: number

  /**
   * The combinations of parts that may be empty, each with the indexes of all its empty parts.
   *
   * @default [NO_EMPTY_PARTS]
   */
  allowedEmptyParts?: ReadonlyArray<ReadonlyArray<number>>
}

export const NO_EMPTY_PARTS: ReadonlyArray<number> = []

/**
 * A compact serialization: `partCount` base64url parts separated by `.`, of which exactly the ones in one of the
 * `allowedEmptyParts` are empty. Anything else gives an `invalid_format` issue with `format` as context.
 */
export function zCompactSerialization(
  format: string,
  { partCount, allowedEmptyParts = [NO_EMPTY_PARTS] }: CompactSerializationOptions
) {
  return z.string().superRefine((value, ctx) => {
    const parts = value.split('.')
    const isCompact =
      parts.length === partCount &&
      allowedEmptyParts.some((emptyParts) =>
        parts.every((part, index) => (part === '') === emptyParts.includes(index))
      ) &&
      parts.every((part) => zBase64Url.safeParse(part).success)

    if (!isCompact) {
      addValidationIssue(ctx, {
        code: 'invalid_format',
        message: `Not a valid compact ${format.toUpperCase()}`,
        context: { format },
      })
    }
  })
}
