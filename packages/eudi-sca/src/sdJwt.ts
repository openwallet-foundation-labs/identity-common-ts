import { base64url, type Hasher } from '@owf/identity-common'
import type { JwtSigning, KbJwt, KbJwtPayload } from '@sd-jwt/core'
import { type CreateResponseClaimsOptions, createResponseClaims } from './responseClaims'

export type CreateKbJwtOptions = CreateResponseClaimsOptions & {
  kbJwt: KbJwt
}

export const createKbJwt = async (
  options: CreateKbJwtOptions,
  /** With `signJws` and `signer`, the key binding JWT is signed and returned in compact serialization. */
  ctx: {
    hasher: Hasher
    getRandomValues: (length: number) => Uint8Array
  } & (JwtSigning | { signJws?: never; signer?: never })
) => {
  const responseClaims = await createResponseClaims(options, ctx)

  const responseClaimKeys = new Set(Object.keys(responseClaims))
  const payloadKeys = new Set(Object.keys(options.kbJwt.payload ?? {}))

  const duplicateKeys = [...responseClaimKeys].filter((key) => payloadKeys.has(key))
  if (duplicateKeys.length > 0) {
    throw new Error(
      `Duplicate claims found in both responseClaims and in the payload of the kbJwt: [${duplicateKeys.join(', ')}]`
    )
  }

  const kbJwtClaims = {
    ...responseClaims,
    ...options.kbJwt.payload,
    transaction_data_hash: base64url.encode(responseClaims.transaction_data_hash),
  }

  // A missing iat, aud or nonce is reported when the key binding JWT is signed, which validates its claims
  const combinedKbJwt = options.kbJwt.setPayload(kbJwtClaims as KbJwtPayload)

  if (ctx.signJws) {
    return await combinedKbJwt.sign({ signJws: ctx.signJws, signer: ctx.signer })
  }

  return combinedKbJwt
}
