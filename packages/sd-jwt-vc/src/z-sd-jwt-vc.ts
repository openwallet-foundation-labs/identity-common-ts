import { zNonEmptyString, zTyp } from '@owf/identity-common'
import { zJwtConfirmation, zJwtHeader } from '@owf/jose'
import { zStatusListReference } from '@owf/token-status-list'
import { zSdJwtDecodedPayload, zSdJwtPayload } from '@sd-jwt/core'
import z from 'zod'

/** The media type of an SD-JWT VC. */
export const SD_JWT_VC_TYP = 'dc+sd-jwt'

/** The media type SD-JWT VC used before draft 06, still accepted when verifying. */
export const SD_JWT_VC_LEGACY_TYP = 'vc+sd-jwt'

/**
 * The claims of an SD-JWT VC that must not be selectively disclosed. The verifier relies on them to
 * decide whether to accept the credential at all, so a holder must not be able to leave them out.
 *
 * @see https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-15.html#section-3.2.2.2
 */
export const SD_JWT_VC_NON_SELECTIVELY_DISCLOSABLE_CLAIMS = [
  'iss',
  'nbf',
  'exp',
  'cnf',
  'vct',
  'vct#integrity',
  'status',
] as const

/**
 * The header of an SD-JWT VC. Its `typ` is what keeps an SD-JWT issued for some other purpose from
 * being accepted as a verifiable credential.
 *
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc#section-3.2.1
 */
export const zSdJwtVcHeader = z
  .object({
    ...zJwtHeader.shape,
    typ: zTyp(SD_JWT_VC_TYP, SD_JWT_VC_LEGACY_TYP),
  })
  .loose()

export type SdJwtVcHeader = z.infer<typeof zSdJwtVcHeader>

/** The claims an SD-JWT VC defines, which the signed and the decoded payload share. */
const sdJwtVcClaims = {
  /** The type of the credential. */
  vct: zNonEmptyString,

  /** Integrity metadata for the type metadata document `vct` resolves to. */
  'vct#integrity': zNonEmptyString.optional(),

  /** The key the credential is bound to. */
  cnf: zJwtConfirmation.optional(),

  /**
   * How to learn the status of the credential. Other status mechanisms than a status list may be
   * used, so only `status_list` is typed.
   */
  status: z.object({ status_list: zStatusListReference.optional() }).loose().optional(),
}

/**
 * The payload of the issuer-signed JWT of an SD-JWT VC, as it is signed.
 *
 * Validating the signed payload rather than the disclosed claims is what makes the claims in
 * {@link SD_JWT_VC_NON_SELECTIVELY_DISCLOSABLE_CLAIMS} meaningful: `vct` has to be there in the clear,
 * so a credential that only discloses it — or leaves it out — is not an SD-JWT VC.
 *
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-sd-jwt-vc#section-3.2.2
 */
export const zSdJwtVcPayload = z
  .object({
    ...zSdJwtPayload.shape,
    ...sdJwtVcClaims,
  })
  .loose()

export type SdJwtVcIssuerSignedPayload = z.infer<typeof zSdJwtVcPayload>

/**
 * The claims of an SD-JWT VC before they are packed, and once the disclosures are processed.
 *
 * Compose on this schema to describe the claims of a credential type:
 *
 * ```ts
 * const zPidClaims = z.object({ ...zSdJwtVcDecodedPayload.shape, vct: z.literal('urn:eudi:pid:1'), given_name: z.string() }).loose()
 * ```
 */
export const zSdJwtVcDecodedPayload = z
  .object({
    ...zSdJwtDecodedPayload.shape,
    ...sdJwtVcClaims,
  })
  .loose()

export type SdJwtVcDecodedPayload = z.infer<typeof zSdJwtVcDecodedPayload>
