import { type CallbackContext, signedAuthorizationRequestJwtHeaderTyp } from '@openid4vc/oauth2'
import { addSecondsToDate } from '@openid4vc/utils'
import { dateToSeconds, parseWithErrorHandling } from '@owf/identity-common'
import { type JwsSigner, jwsHeaderFromSigner, signGeneralJws } from '@owf/jose'
import type { VerifierAttestations } from '../models/z-verifier-attestations'
import { validateOpenid4vpAuthorizationRequestDcApiPayload } from './validate-authorization-request-dc-api'
import {
  type Openid4vpMultiSignedAuthorizationRequest,
  type Openid4vpMultiSignedAuthorizationRequestPayload,
  zOpenid4vpMultiSignedAuthorizationRequest,
  zOpenid4vpMultiSignedAuthorizationRequestHeader,
  zOpenid4vpMultiSignedAuthorizationRequestPayload,
} from './z-authorization-request-multi-signed'

export interface Openid4vpMultiSignedAuthorizationRequestSignature {
  /**
   * The request parameters that depend on the client identifier, and other header parameters, such as the `jwt` with the
   * attestation for the `verifier_attestation` prefix. The parameters that identify the `signer`, such as `x5c` and
   * `trust_chain`, are added.
   */
  protectedHeader: {
    client_id: string
    verifier_info?: VerifierAttestations
    [parameter: string]: unknown
  }

  signer: JwsSigner
}

export interface CreateOpenid4vpMultiSignedAuthorizationRequestOptions {
  /**
   * The request parameters that all signatures share, including `client_metadata`. `expected_origins` is required, and
   * `response_mode` must be a DC API response mode.
   */
  authorizationRequestPayload: Openid4vpMultiSignedAuthorizationRequestPayload

  /**
   * A signature for each client identifier. The wallet uses the first one it supports and trusts.
   */
  signatures: [
    Openid4vpMultiSignedAuthorizationRequestSignature,
    ...Openid4vpMultiSignedAuthorizationRequestSignature[],
  ]

  /**
   * Number of seconds after which the request will expire
   */
  expiresInSeconds: number

  callbacks: Pick<CallbackContext, 'signJws'>

  /**
   * Date that should be used as now, for the `iat` and `exp` of the request. If not provided current date will be used.
   */
  now?: Date
}

/**
 * Creates an OpenID4VP authorization request for the Digital Credentials API that is signed for several client
 * identifiers, for wallets that support different trust frameworks (OpenID4VP 1.0 Appendix A.3.2.2).
 *
 * @returns The `authorizationRequest`, which is the `data` of a request with the protocol `openid4vp-v1-multisigned`, and
 *   the `authorizationRequestPayload` to parse the response with
 */
export async function createOpenid4vpMultiSignedAuthorizationRequest(
  options: CreateOpenid4vpMultiSignedAuthorizationRequestOptions
): Promise<{
  authorizationRequestPayload: Openid4vpMultiSignedAuthorizationRequestPayload
  authorizationRequest: Openid4vpMultiSignedAuthorizationRequest
}> {
  const { callbacks, expiresInSeconds, now = new Date() } = options

  const authorizationRequestPayload = parseWithErrorHandling(
    zOpenid4vpMultiSignedAuthorizationRequestPayload,
    options.authorizationRequestPayload,
    'Invalid authorization request. Could not parse the payload of the multi-signed openid4vp authorization request.'
  )
  validateOpenid4vpAuthorizationRequestDcApiPayload({
    params: authorizationRequestPayload,
    isJarRequest: true,
    disableOriginValidation: true,
  })

  const [firstSignature, ...otherSignatures] = options.signatures
  const toJwsSignature = ({ protectedHeader, signer }: Openid4vpMultiSignedAuthorizationRequestSignature) => ({
    signer,
    protectedHeader: parseWithErrorHandling(
      zOpenid4vpMultiSignedAuthorizationRequestHeader,
      { ...jwsHeaderFromSigner(signer), ...protectedHeader, typ: signedAuthorizationRequestJwtHeaderTyp },
      'Invalid authorization request. Could not parse a protected header of the multi-signed openid4vp authorization request.'
    ),
  })

  const { jws } = await signGeneralJws({
    payload: {
      iat: dateToSeconds(now),
      exp: dateToSeconds(addSecondsToDate(now, expiresInSeconds)),
      aud: 'https://self-issued.me/v2',
      ...authorizationRequestPayload,
    },
    signatures: [toJwsSignature(firstSignature), ...otherSignatures.map(toJwsSignature)],
    signJwsCallback: callbacks.signJws,
  })

  return {
    authorizationRequestPayload,
    authorizationRequest: parseWithErrorHandling(zOpenid4vpMultiSignedAuthorizationRequest, jws),
  }
}
