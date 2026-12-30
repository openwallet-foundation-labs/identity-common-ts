import { Oauth2Error, Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { concatBytes, stringToBytes } from '@owf/identity-common'
import type { Openid4vpAuthorizationRequest } from '../authorization-request/z-authorization-request'
import type { Openid4vpAuthorizationRequestDcApi } from '../authorization-request/z-authorization-request-dc-api'

export interface CreateSessionInfoOptions {
  authorizationRequestPayload: Openid4vpAuthorizationRequest | Openid4vpAuthorizationRequestDcApi

  /** The origin of the request, required for the response mode `dc_api.jwt`. */
  origin?: string
}

/**
 * Creates the `session_info` that the wallet and the verifier use as the HPKE `info`, so that a response can only be
 * decrypted for the request it was created for (OpenID4VP 1.1 Section 8.3.1).
 *
 * @throws Oauth2ServerErrorResponseError with error `invalid_request` when the request can't be answered with HPKE.
 * @throws Oauth2Error when the `origin` is missing or not ASCII.
 */
export function createSessionInfo({ authorizationRequestPayload, origin }: CreateSessionInfoOptions): Uint8Array {
  if (authorizationRequestPayload.response_mode === 'direct_post.jwt') {
    const { client_id, nonce, response_uri } = authorizationRequestPayload
    return encodeSessionInfo('OpenID4VP-si', { client_id, nonce, response_uri })
  }

  if (authorizationRequestPayload.response_mode === 'dc_api.jwt') {
    if (!isPrintableAscii(origin)) {
      throw new Oauth2Error(`An 'origin' is required to encrypt or decrypt a 'dc_api.jwt' response with HPKE.`)
    }

    return encodeSessionInfo('OpenID4VPDCAPI-si', { origin, nonce: authorizationRequestPayload.nonce })
  }

  throw new Oauth2ServerErrorResponseError({
    error: Oauth2ErrorCodes.InvalidRequest,
    error_description: `HPKE can only be used for the response modes 'direct_post.jwt' and 'dc_api.jwt'.`,
  })
}

// The fields are defined as ASCII, so there is no encoding that both sides agree on for other characters
const isPrintableAscii = (value: string | undefined): value is string => !!value && /^[\x20-\x7e]+$/.test(value)

function encodeSessionInfo(identifier: string, fields: Record<string, string | undefined>) {
  const separator = Uint8Array.of(0xff)
  const encodedFields = Object.entries(fields).flatMap(([name, value]) => {
    if (!isPrintableAscii(value)) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `The '${name}' must be present and only contain printable ASCII characters to use HPKE.`,
      })
    }

    return [separator, stringToBytes(value)]
  })

  return concatBytes(stringToBytes(identifier), ...encodedFields)
}
