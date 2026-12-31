import { type CallbackContext, Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { omitUndefined, parseWithErrorHandling } from '@owf/identity-common'
import { decodeBase64UrlJsonObject, decodeJwt, parseJws } from '@owf/jose'
import { Openid4vpAuthorizationRequestError } from '../../authorization-request/Openid4vpAuthorizationRequestError'
import {
  type Openid4vpMultiSignedAuthorizationRequest,
  zOpenid4vpMultiSignedAuthorizationRequestHeader,
  zOpenid4vpMultiSignedAuthorizationRequestPayload,
} from '../../authorization-request/z-authorization-request-multi-signed'
import { getOpenid4vpClientId } from '../../client-identifier-prefix/parse-client-identifier-prefix'
import type { WalletMetadata } from '../../models/z-wallet-metadata'
import { requestObjectServerError, type VerifiedJarRequest, verifyJarRequestObject } from './verify-jar-request'

export interface VerifyMultiSignedRequestOptions {
  request: Openid4vpMultiSignedAuthorizationRequest
  callbacks: Pick<CallbackContext, 'verifyJws'>
  wallet?: { metadata?: WalletMetadata }
  now?: Date
  allowedSkewInSeconds?: number
}

/**
 * Verifies a multi-signed request (OpenID4VP 1.0 Appendix A.3.2.2) with the first signature whose client identifier
 * prefix the wallet supports and that verifies. The result has the parameters in the protected header of that signature
 * only, the other signatures are not used.
 *
 * @throws Openid4vpAuthorizationRequestError if no signature can be used, with the payload without a client identifier
 */
export async function verifyMultiSignedRequest(options: VerifyMultiSignedRequestOptions): Promise<VerifiedJarRequest> {
  const { request } = options

  const sharedPayload = parseWithErrorHandling(
    zOpenid4vpMultiSignedAuthorizationRequestPayload,
    decodeBase64UrlJsonObject(request.payload, 'payload of the multi-signed request', ['payload']),
    'Invalid authorization request. Could not parse the payload of the multi-signed openid4vp authorization request.'
  )

  const errors: Oauth2ServerErrorResponseError[] = []
  for (const signatureIndex of request.signatures.keys()) {
    try {
      return await verifySignature(options, signatureIndex)
    } catch (error) {
      // A mistake of the caller, not a signature that cannot be used
      const serverError = requestObjectServerError(error)
      if (!serverError) throw error
      errors.push(serverError)
    }
  }

  // Such as an expired request, which is the same for every signature
  const isSameError = errors.every(
    ({ errorResponse }) => errorResponse.error_description === errors[0].errorResponse.error_description
  )
  throw new Openid4vpAuthorizationRequestError(
    isSameError
      ? errors[0]
      : new Oauth2ServerErrorResponseError(
          {
            error: Oauth2ErrorCodes.InvalidRequestObject,
            error_description: 'None of the signatures of the multi-signed request can be used.',
          },
          {
            cause: errors,
            internalMessage: `None of the signatures of the multi-signed request can be used.\n${errors.map(({ message }, index) => `Signature ${index}: ${message}`).join('\n')}`,
          }
        ),
    { authorizationRequestPayload: sharedPayload }
  )
}

async function verifySignature(options: VerifyMultiSignedRequestOptions, signatureIndex: number) {
  const { request, callbacks, wallet } = options

  // Each signature is over the same bytes as the compact serialization of its protected header and the payload, so it
  // is verified like the request object of a request with one signature. The unprotected header is not used.
  const { encodedProtectedHeader, encodedPayload, signature } = parseJws({ jws: request, signatureIndex })
  const jwt = decodeJwt({
    jwt: `${encodedProtectedHeader}.${encodedPayload}.${signature}`,
    headerSchema: zOpenid4vpMultiSignedAuthorizationRequestHeader,
  })

  const { client_id, verifier_info, trust_chain } = jwt.header
  const { clientIdPrefix } = getOpenid4vpClientId({ clientId: client_id, responseMode: jwt.payload.response_mode })
  const supportedPrefixes = wallet?.metadata?.client_id_prefixes_supported
  if (supportedPrefixes && !supportedPrefixes.includes(clientIdPrefix)) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `The client identifier prefix '${clientIdPrefix}' is not supported.`,
    })
  }

  const verified = await verifyJarRequestObject({
    jwt: { ...jwt, payload: { ...jwt.payload, ...omitUndefined({ verifier_info, trust_chain }), client_id } },
    callbacks,
    now: options.now,
    allowedSkewInSeconds: options.allowedSkewInSeconds,
  })

  return { ...verified, sendBy: 'value' as const }
}
