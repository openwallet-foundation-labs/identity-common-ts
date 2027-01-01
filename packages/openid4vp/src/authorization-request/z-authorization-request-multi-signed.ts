import { signedAuthorizationRequestJwtHeaderTyp } from '@openid4vc/oauth2'
import { zNonEmptyString, zTyp } from '@owf/identity-common'
import { zGeneralJws, zJwtHeader } from '@owf/jose'
import { z } from 'zod'
import type { Openid4vpJarAuthorizationRequest } from '../jar/z-jar-authorization-request'
import { zVerifierAttestations } from '../models/z-verifier-attestations'
import { zOpenid4vpAuthorizationRequestDcApi } from './z-authorization-request-dc-api'
import type { Openid4vpAuthorizationRequestPayload } from './z-authorization-request-payload'

/**
 * A multi-signed request over the Digital Credentials API, in general JWS JSON Serialization (OpenID4VP 1.0 Appendix
 * A.3.2.2). It is the `data` of a request with the protocol `openid4vp-v1-multisigned`.
 */
export const zOpenid4vpMultiSignedAuthorizationRequest = zGeneralJws.extend({ payload: zNonEmptyString })
export type Openid4vpMultiSignedAuthorizationRequest = z.infer<typeof zOpenid4vpMultiSignedAuthorizationRequest>

const zOnlyInProtectedHeader = z
  .never('The parameter MUST only be present in the protected header of each signature of a multi-signed request')
  .optional()

/**
 * The payload that the signatures of a multi-signed request share. The parameters that depend on the client identifier
 * are only allowed in the protected headers (OpenID4VP 1.0 Appendix A.3.2.2).
 */
export const zOpenid4vpMultiSignedAuthorizationRequestPayload = zOpenid4vpAuthorizationRequestDcApi.extend({
  client_id: zOnlyInProtectedHeader,
  verifier_info: zOnlyInProtectedHeader,
  trust_chain: zOnlyInProtectedHeader,
})
export type Openid4vpMultiSignedAuthorizationRequestPayload = z.infer<
  typeof zOpenid4vpMultiSignedAuthorizationRequestPayload
>

/**
 * The protected header of a signature of a multi-signed request. The `typ` is the one of every request object (OpenID4VP
 * 1.0 Section 5).
 */
export const zOpenid4vpMultiSignedAuthorizationRequestHeader = z
  .object({
    ...zJwtHeader.shape,
    typ: zTyp(signedAuthorizationRequestJwtHeaderTyp),
    client_id: zNonEmptyString,
    verifier_info: zVerifierAttestations.min(1).optional(),
  })
  .loose()

export function isOpenid4vpMultiSignedAuthorizationRequest(
  request:
    | Openid4vpAuthorizationRequestPayload
    | Openid4vpJarAuthorizationRequest
    | Openid4vpMultiSignedAuthorizationRequest
): request is Openid4vpMultiSignedAuthorizationRequest {
  // Every other request has one of these. It can have `payload` and `signatures` too, which are ignored then.
  return !('response_type' in request || 'request' in request || 'request_uri' in request)
}
