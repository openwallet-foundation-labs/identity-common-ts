import { isJwtTyp, zNonEmptyString } from '@owf/identity-common'
import { zJwtHeader, zJwtPayload } from '@owf/jose'
import z from 'zod'
import { KB_JWT_TYP, type OmitKeys } from './types'

/**
 * The header of an issuer-signed JWT of an SD-JWT.
 *
 * RFC 9901 does not require a `typ`, so this only rules out the one that says the token is something
 * else: a key binding JWT, which is signed by the holder, must never be accepted as the credential
 * itself. A profile requires its own `typ` by composing on this schema, as SD-JWT VC does with
 * `dc+sd-jwt`.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9901#section-10.11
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
 * The payload of an issuer-signed JWT of an SD-JWT, as it is signed: with the digests of the
 * selectively disclosable claims rather than the claims themselves.
 *
 * Only the top level is described. Nested `_sd` arrays and array element digests are validated while
 * the disclosures are processed, as their place in the payload is not known upfront.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9901#section-4.1
 */
export const zSdJwtPayload = z
  .object({
    ...zJwtPayload.shape,

    /**
     * The hash algorithm the digests are computed with. Which algorithms are acceptable is a policy
     * decision, checked against `allowedDisclosureHashAlgorithms` when the disclosures are processed.
     */
    _sd_alg: zNonEmptyString.optional(),

    /** The digests of the selectively disclosable claims at the top level. */
    _sd: z.array(zNonEmptyString).optional(),
  })
  .loose()

export type IssuerSignedJwtPayload = z.infer<typeof zSdJwtPayload>

/**
 * The claims of an SD-JWT before they are packed into digests and disclosures, and once the
 * disclosures are processed again: the registered JWT claims, and any other claim.
 *
 * Compose on this schema to describe the claims of a specific SD-JWT. Unlike the payload as it is
 * signed, a claim that is selectively disclosable can be required here: requiring it means an issuer
 * has to issue it, and a holder has to disclose it.
 *
 * @example
 * ```ts
 * const zEmployeeClaims = z.object({ ...zSdJwtDecodedPayload.shape, employee_id: z.string() }).loose()
 * ```
 */
export const zSdJwtDecodedPayload = z
  .object({
    ...zJwtPayload.shape,
  })
  .loose()

export type SdJwtDecodedPayload = z.infer<typeof zSdJwtDecodedPayload>

/**
 * The claims of an SD-JWT once its disclosures are processed: the payload the issuer signed, without
 * the digests and the hash algorithm that were only there to carry the selectively disclosable claims.
 *
 * Claims that are selectively disclosable are not known from the schema of the signed payload, so
 * they are typed by its index signature. Claims the schema requires are required here too: they are
 * not selectively disclosable, so they are always there.
 */
export type DisclosedPayload<Payload> = OmitKeys<Payload, '_sd' | '_sd_alg'>
