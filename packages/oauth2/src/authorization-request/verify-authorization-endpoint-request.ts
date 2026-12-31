import { JoseError } from '@owf/jose'
import type { CallbackContext } from '../callbacks'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { Oauth2AuthorizationEndpointError } from '../error/Oauth2AuthorizationEndpointError'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import { type VerifiedJarRequest, verifyJarRequest } from '../jar/handle-jar-request/verify-jar-request'
import {
  type VerifyAuthorizationRequestOptions,
  verifyAuthorizationRequestRedirectUri,
  verifyAuthorizationRequestResponseType,
} from './verify-authorization-request'
import type { VerifyPushedAuthorizationRequestOptions } from './verify-pushed-authorization-request'
import type { PushedAuthorizationRequest } from './z-authorization-request'

export interface VerifyAuthorizationEndpointRequestOptions
  extends Pick<VerifyAuthorizationRequestOptions, 'authorizationServerMetadata' | 'now'> {
  /**
   * The authorization request returned from `parseAuthorizationEndpointRequest`, or for a pushed authorization
   * request the one that was stored for its `request_uri`.
   */
  authorizationRequest: {
    client_id: string
    redirect_uri?: string
    response_type?: string
    state?: string
  }

  /**
   * The `client_id` and `request_uri` of the request. If this value was returned from
   * `parseAuthorizationEndpointRequest` you MUST provide it, to ensure that the client is the one that pushed the
   * stored authorization request (RFC 9126 Section 2.2).
   */
  pushedAuthorizationRequest?: PushedAuthorizationRequest

  /**
   * The request object to verify. If `authorizationRequestJwt` was returned from `parseAuthorizationEndpointRequest`
   * you MUST provide this value to ensure the JWT is verified. The `signer` MUST be a key of the client
   * (RFC 9101 Section 6.2).
   */
  authorizationRequestJwt?: VerifyPushedAuthorizationRequestOptions['authorizationRequestJwt']

  /**
   * The redirect URIs registered for the client. The `redirect_uri` of the authorization request MUST exactly match
   * one of them (RFC 9700 Section 4.1.3), and it can only be left out if a single redirect URI is registered
   * (RFC 6749 Section 3.1.2.3).
   *
   * If the authorization server accepted a `redirect_uri` that is not registered from an authenticated client in a
   * pushed authorization request (RFC 9126 Section 2.4), it is the one to provide here for that request.
   */
  allowedRedirectUris: string[]

  /**
   * Allowed clock skew in seconds for the `exp`, `nbf` and `iat` checks of the request object.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number

  callbacks: Pick<CallbackContext, 'verifyJws'>
}

export interface VerifyAuthorizationEndpointRequestReturn {
  /**
   * The redirect URI to send the authorization response to: the `redirect_uri` of the authorization request, or the
   * registered one if it was left out.
   */
  redirectUri: string

  /**
   * The verified JAR request, if `authorizationRequestJwt` was provided
   */
  jar?: VerifiedJarRequest
}

/**
 * Verify a request to the authorization endpoint.
 *
 * @throws {Oauth2AuthorizationEndpointError} if the error may be sent to its `redirectUri`
 * @throws {Oauth2ServerErrorResponseError} if the error must not be sent to the `redirect_uri`
 */
export async function verifyAuthorizationEndpointRequest(
  options: VerifyAuthorizationEndpointRequestOptions
): Promise<VerifyAuthorizationEndpointRequestReturn> {
  const { authorizationRequest, pushedAuthorizationRequest, authorizationRequestJwt, allowedRedirectUris } = options

  if (pushedAuthorizationRequest && pushedAuthorizationRequest.client_id !== authorizationRequest.client_id) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: 'client_id does not match the client_id of the pushed authorization request.',
    })
  }

  // Before the other checks, as their errors are sent to the redirect_uri (RFC 6749 Section 4.1.2.1)
  verifyAuthorizationRequestRedirectUri(authorizationRequest.redirect_uri, allowedRedirectUris)
  const redirectUri = authorizationRequest.redirect_uri ?? allowedRedirectUris[0]

  try {
    const jar = authorizationRequestJwt
      ? await verifyJarRequest({
          authorizationRequestJwt: authorizationRequestJwt.jwt,
          jarRequestParams: authorizationRequest,
          callbacks: options.callbacks,
          jwtSigner: authorizationRequestJwt.signer,
          now: options.now,
          allowedSkewInSeconds: options.allowedSkewInSeconds,
        })
      : undefined

    verifyAuthorizationRequestResponseType(
      authorizationRequest.response_type,
      options.authorizationServerMetadata.response_types_supported
    )

    return { redirectUri, jar }
  } catch (error) {
    const redirect = { redirectUri, state: authorizationRequest.state, cause: error }
    if (error instanceof Oauth2ServerErrorResponseError) {
      throw new Oauth2AuthorizationEndpointError(error.errorResponse, redirect)
    }

    // A wrong option, such as a negative skew, is a mistake of the server, not of the request object
    if (error instanceof JoseError && !error.findIssue('invalid_argument')) {
      // RFC 9101 Section 6.2
      throw new Oauth2AuthorizationEndpointError(
        {
          error: Oauth2ErrorCodes.InvalidRequestObject,
          error_description: 'The request object could not be verified.',
        },
        redirect
      )
    }

    throw error
  }
}
