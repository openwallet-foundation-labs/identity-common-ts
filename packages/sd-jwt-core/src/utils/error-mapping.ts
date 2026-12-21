import { prefixIssuePaths } from '@owf/identity-common'
import { JoseError } from '@owf/jose'
import type { HasherAndAlg } from '../types'
import { Disclosure } from './disclosure'
import { SdJwtError } from './error'

/**
 * The error as an `SdJwtError`: a `JoseError` with its issues and itself as `cause`. With a `pathPrefix`,
 * the issues of a `JoseError` or an `SdJwtError` are below it, e.g. `kbJwt` for the Key Binding JWT. Any
 * other error is returned as it is.
 */
export function toSdJwtError(error: unknown, ...pathPrefix: Array<string | number>): unknown {
  const isJoseError = error instanceof JoseError
  if (!isJoseError && !(error instanceof SdJwtError && pathPrefix.length > 0)) return error

  const sdJwtError = new SdJwtError(error.message, {
    issues: pathPrefix.reduceRight((issues, segment) => prefixIssuePaths(segment, issues), error.issues),
    details: error.details,
    cause: isJoseError ? error : error.cause,
    verificationErrorCode: isJoseError ? undefined : error.verificationErrorCode,
  })
  // The message of the error already lists its issues
  sdJwtError.message = error.message
  return sdJwtError
}

/** Decodes the disclosures of an SD-JWT, an error of one with its issues below `['disclosures', index]` */
export const decodeDisclosures = (encodedDisclosures: string[], hash: HasherAndAlg): Promise<Disclosure[]> =>
  Promise.all(
    encodedDisclosures.map((encoded, index) =>
      Disclosure.fromEncode(encoded, hash).catch((error: unknown) => {
        throw toSdJwtError(error, 'disclosures', index)
      })
    )
  )
