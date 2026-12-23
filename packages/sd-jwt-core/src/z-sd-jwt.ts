import { addValidationIssue, isJwtTyp, zNonEmptyString } from '@owf/identity-common'
import { zJwtHeader, zJwtPayload } from '@owf/jose'
import z from 'zod'
import { IANA_HASH_ALGORITHMS, KB_JWT_TYP, type OmitKeys } from './types'

/**
 * The header of an issuer-signed JWT. It needs no `typ`, but must not have the `typ` of a key binding JWT
 * (RFC 9901 Section 10.11). A profile composes its own `typ` on it.
 */
export const zSdJwtHeader = z
  .object({
    ...zJwtHeader.shape,
  })
  .loose()
  .refine((header) => !isJwtTyp(header.typ, KB_JWT_TYP), {
    message: `The issuer-signed JWT of an SD-JWT must not have typ '${KB_JWT_TYP}'`,
    path: ['typ'],
  })

export type IssuerSignedJwtHeader = z.infer<typeof zSdJwtHeader>

/**
 * The payload of an issuer-signed JWT as it is signed, with digests (RFC 9901 Section 4.1). Only the top level is
 * described: nested digests are validated when the disclosures are processed.
 */
export const zSdJwtPayload = z
  .object({
    ...zJwtPayload.shape,

    /**
     * The hash algorithm of the digests, which must be understood (RFC 9901 Section 7.1, step 2.d): one of
     * `IANA_HASH_ALGORITHMS`. Checked against `allowedDisclosureHashAlgorithms` when the disclosures are processed.
     */
    _sd_alg: zNonEmptyString
      .superRefine((alg, ctx) => {
        if (!IANA_HASH_ALGORITHMS.some((supported) => supported === alg)) {
          addValidationIssue(ctx, {
            code: 'unsupported',
            message: 'The hash algorithm is not supported',
            context: { supported: [...IANA_HASH_ALGORITHMS] },
          })
        }
      })
      .optional(),

    /** The digests of the selectively disclosable claims at the top level. */
    _sd: z.array(zNonEmptyString).optional(),
  })
  .loose()

export type IssuerSignedJwtPayload = z.infer<typeof zSdJwtPayload>

/**
 * The claims of an SD-JWT before they are packed, and once the disclosures are processed. Compose on it to describe
 * the claims of an SD-JWT: a claim required here has to be issued and disclosed.
 */
export const zSdJwtDecodedPayload = z
  .object({
    ...zJwtPayload.shape,
  })
  .loose()

export type SdJwtDecodedPayload = z.infer<typeof zSdJwtDecodedPayload>

/**
 * The claims of an SD-JWT once its disclosures are processed, typed from the schema of the signed payload. The
 * selectively disclosed claims are typed by its index signature.
 */
export type DisclosedPayload<Payload> = OmitKeys<Payload, '_sd' | '_sd_alg'>
