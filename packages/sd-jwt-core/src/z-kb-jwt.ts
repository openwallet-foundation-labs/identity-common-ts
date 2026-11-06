import { zNonEmptyString, zNumericDate, zTyp } from '@owf/identity-common'
import { zJwtHeader, zJwtPayload } from '@owf/jose'
import z from 'zod'
import { KB_JWT_TYP } from './types'

/**
 * The header of a Key Binding JWT.
 *
 * The `typ` is what keeps a token signed by the holder for some other purpose from being presented
 * as a key binding: it is the one thing a verifier can check before trusting anything else in it.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9901#section-4.3
 */
export const zKbJwtHeader = z
  .object({
    ...zJwtHeader.shape,
    typ: zTyp(KB_JWT_TYP),
  })
  .loose()

export type KbJwtHeader = z.infer<typeof zKbJwtHeader>

/**
 * The claims a Key Binding JWT must carry.
 *
 * All four are REQUIRED by RFC 9901, so they are expressed here rather than as a list of checks:
 * a key binding JWT missing any of them is not a key binding JWT, and never reaches the code that
 * compares the nonce or the hash.
 *
 * @see https://www.rfc-editor.org/rfc/rfc9901#section-4.3
 */
export const zKbJwtPayload = z
  .object({
    ...zJwtPayload.shape,
    /** The time the key binding JWT was created. */
    iat: zNumericDate,
    /** The intended receiver, which is the verifier the presentation is for. */
    aud: zNonEmptyString,
    /** The nonce the verifier issued, which is what makes the presentation unreplayable. */
    nonce: zNonEmptyString,
    /** The hash over the issuer-signed JWT and the disclosures being presented. */
    sd_hash: zNonEmptyString,
  })
  .loose()

export type KbJwtPayload = z.infer<typeof zKbJwtPayload>
