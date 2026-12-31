import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { zHttpsUrl } from '@openid4vc/utils'
import type { WalletMetadata } from '../models/z-wallet-metadata'
import type { Openid4vpAuthorizationRequest } from './z-authorization-request'

export interface WalletVerificationOptions {
  /**
   * The `wallet_nonce` the request must contain. When resolving a request, it is sent to the `request_uri` if
   * `request_uri_method` is `post` (OpenID4VP 1.0 Section 5.10). A request without `request_uri`, so a request object
   * passed by value or an unsigned request, is rejected unless it contains the nonce.
   *
   * It gives no replay protection if the request object is fetched with GET: the verifier does not receive the nonce
   * then, so it is not checked. `request_uri_method` is not signed, so anyone who relays the request can remove it or
   * set it to `get`. A wallet that requires replay protection must compare `authorizationRequestPayload.wallet_nonce`
   * of the resolved request with the nonce itself, which rejects request objects fetched with GET.
   */
  nonce?: string

  /**
   * The `wallet_metadata`. When resolving a request, it is sent to the `request_uri` if `request_uri_method` is `post`.
   */
  metadata?: WalletMetadata
}

export interface ValidateOpenid4vpAuthorizationRequestPayloadOptions {
  params: Openid4vpAuthorizationRequest
  walletVerificationOptions?: WalletVerificationOptions
}

/**
 * Validate the OpenID4VP Authorization Request parameters
 */
export const validateOpenid4vpAuthorizationRequestPayload = (
  options: ValidateOpenid4vpAuthorizationRequestPayloadOptions
) => {
  const { params, walletVerificationOptions } = options

  if (!params.redirect_uri && !params.response_uri) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `Missing required 'redirect_uri' or 'response_uri' in openid4vp authorization request.`,
    })
  }

  if (params.response_uri && !['direct_post', 'direct_post.jwt'].find((mode) => mode === params.response_mode)) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `The 'response_mode' parameter MUST be 'direct_post' or 'direct_post.jwt' when 'response_uri' is provided. Current: ${params.response_mode}`,
    })
  }

  // OpenID4VP 1.0 Section 8.2, which also applies to direct_post.jwt (Section 8.3.1)
  if (params.redirect_uri && (params.response_mode === 'direct_post' || params.response_mode === 'direct_post.jwt')) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `The 'redirect_uri' parameter MUST NOT be present when 'response_mode' is '${params.response_mode}'.`,
    })
  }

  if (
    [params.presentation_definition_uri, params.presentation_definition, params.dcql_query, params.scope].filter(
      Boolean
    ).length > 1
  ) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description:
        'Exactly one of the following parameters MUST be present in the authorization request: dcql_query, presentation_definition, presentation_definition_uri, or a scope value representing a Presentation Definition.',
    })
  }

  if (params.request_uri_method && !params.request_uri) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description:
        'The "request_uri_method" parameter MUST NOT be present in the authorization request if the "request_uri" parameter is not present.',
    })
  }

  // OpenID4VP 1.0 Section 5.1: the values are case-sensitive
  if (params.request_uri_method && !['get', 'post'].includes(params.request_uri_method)) {
    throw new Oauth2ServerErrorResponseError(
      {
        error: Oauth2ErrorCodes.InvalidRequestUriMethod,
        error_description: `The 'request_uri_method' parameter MUST be 'get' or 'post'.`,
      },
      { sensitive: { requestUriMethod: params.request_uri_method } }
    )
  }

  if (params.trust_chain && !zHttpsUrl.safeParse(params.client_id).success) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description:
        'The "trust_chain" parameter MUST NOT be present in the authorization request if the "client_id" is not an OpenID Federation Entity Identifier starting with http:// or https://.',
    })
  }

  if (walletVerificationOptions?.nonce !== undefined && !params.wallet_nonce) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description:
        'The "wallet_nonce" parameter MUST be present in the authorization request when the wallet "nonce" option is provided.',
    })
  }

  if (walletVerificationOptions?.nonce !== undefined && walletVerificationOptions.nonce !== params.wallet_nonce) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description:
        'The "wallet_nonce" parameter MUST match the wallet "nonce" option when the wallet "nonce" option is provided.',
    })
  }

  if (params.client_id.startsWith('web-origin:') || params.client_id.startsWith('origin:')) {
    throw new Oauth2ServerErrorResponseError(
      {
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `The 'client_id' parameter MUST NOT use the 'web-origin' or 'origin' client identifier prefix when not using the dc_api response mode.`,
      },
      { sensitive: { clientId: params.client_id } }
    )
  }
}
