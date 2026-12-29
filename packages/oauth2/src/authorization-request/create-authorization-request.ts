import { createZodFetcher, Headers, InvalidFetchResponseError, objectToQueryParams } from '@openid4vc/utils'
import { CommonMediaTypes, ValidationError } from '@owf/identity-common'
import { calculateJwkThumbprint } from '@owf/jose'
import type { CallbackContext } from '../callbacks'
import { extractClientAttestationChallengeFromHeaders } from '../client-attestation/client-attestation-challenge'
import { authorizationServerRequestWithRetry } from '../common/authorization-server-request-retry'
import { zOauth2ErrorResponse } from '../common/z-oauth2-error'
import { createDpopHeadersForRequest, extractDpopNonceFromHeaders, type RequestDpopOptions } from '../dpop/dpop'
import { Oauth2ClientErrorResponseError } from '../error/Oauth2ClientErrorResponseError'
import { Oauth2Error } from '../error/Oauth2Error'
import type { AuthorizationServerMetadata } from '../metadata/authorization-server/z-authorization-server-metadata'
import { createPkce } from '../pkce'
import {
  type AuthorizationRequest,
  type PushedAuthorizationRequest,
  zPushedAuthorizationResponse,
} from './z-authorization-request'

export interface CreateAuthorizationRequestUrlOptions {
  /**
   * Callback context mostly for crypto related functionality
   */
  callbacks: Pick<
    CallbackContext,
    'fetch' | 'fetchLimits' | 'hash' | 'generateRandom' | 'signJws' | 'clientAuthentication'
  >

  /**
   * Metadata of the authorization server for which to create the authorization request url
   */
  authorizationServerMetadata: AuthorizationServerMetadata

  /**
   * The client id to use for the authorization request.
   *
   * For authorization requests the `client_id` is ALWAYS required, even if client authentication is used
   * (which differs from the token endpoint). This should match with the client_id that will be used for
   * client authentication
   */
  clientId: string

  /**
   * Scope to request for the authorization request
   */
  scope?: string

  /**
   * State for the authorization request
   */
  state?: string

  /**
   * The resource to which access is being requested. This can help the authorization
   * server in determining the resource server to handle the authorization request for
   */
  resource?: string

  /**
   * Redirect uri to include in the authorization request
   */
  redirectUri?: string

  /**
   * Additional payload to include in the authorization request. Items will be encoded and sent
   * using x-www-form-urlencoded format. Nested items (JSON) will be stringified and url encoded.
   */
  additionalRequestPayload?: Record<string, unknown>

  /**
   * Code verifier to use for pkce. If not provided a value will generated when pkce is supported
   */
  pkceCodeVerifier?: string

  /**
   * DPoP options
   *
   * If PAR is not used only the `dpop_jkt` property will be included in the request
   */
  dpop?: RequestDpopOptions

  /**
   * Client attestation challenge from an earlier response of the authorization server, used for the first PAR attempt
   */
  attestationChallenge?: string
}

/**
 * Create an authorization request url that can be used for authorization.
 *
 * If the authorization server supports Pushed Authorization Requests (PAR) the
 * request will first be pushed to the authorization request, and a reference to
 * the authorization request will be returned (using the 'request_uri' param).
 */
export async function createAuthorizationRequestUrl(options: CreateAuthorizationRequestUrlOptions) {
  const authorizationServerMetadata = options.authorizationServerMetadata

  const pushedAuthorizationRequestEndpoint = authorizationServerMetadata.pushed_authorization_request_endpoint
  if (!authorizationServerMetadata.authorization_endpoint) {
    throw new Oauth2Error(
      `Unable to create authorization request url. Authorization server '${authorizationServerMetadata.issuer}' has no 'authorization_endpoint'`
    )
  }

  // PKCE
  const pkce = authorizationServerMetadata.code_challenge_methods_supported
    ? await createPkce({
        allowedCodeChallengeMethods: authorizationServerMetadata.code_challenge_methods_supported,
        callbacks: options.callbacks,
        codeVerifier: options.pkceCodeVerifier,
      })
    : undefined

  const authorizationRequest: AuthorizationRequest = {
    ...options.additionalRequestPayload,
    response_type: 'code',
    client_id: options.clientId,
    redirect_uri: options.redirectUri,
    resource: options.resource,
    scope: options.scope,
    state: options.state,
    code_challenge: pkce?.codeChallenge,
    code_challenge_method: pkce?.codeChallengeMethod,
  }
  let pushedAuthorizationRequest: PushedAuthorizationRequest | undefined
  let dpop: RequestDpopOptions | undefined = options.dpop
  let attestationChallenge = options.attestationChallenge

  if (authorizationServerMetadata.require_pushed_authorization_requests || pushedAuthorizationRequestEndpoint) {
    // Use PAR if supported or required
    if (!pushedAuthorizationRequestEndpoint) {
      throw new Oauth2Error(
        `Authorization server '${authorizationServerMetadata.issuer}' indicated that pushed authorization requests are required, but the 'pushed_authorization_request_endpoint' is missing in the authorization server metadata.`
      )
    }

    const parResult = await authorizationServerRequestWithRetry({
      dpop: options.dpop,
      attestationChallenge,
      request: async ({ dpop, attestationChallenge }) => {
        const dpopHeaders = dpop
          ? await createDpopHeadersForRequest({
              request: {
                method: 'POST',
                url: pushedAuthorizationRequestEndpoint,
              },
              signer: dpop.signer,
              callbacks: options.callbacks,
              nonce: dpop.nonce,
            })
          : undefined

        return await pushAuthorizationRequest({
          authorizationServerMetadata,
          authorizationRequest,
          pushedAuthorizationRequestEndpoint,
          callbacks: options.callbacks,
          headers: dpopHeaders,
          attestationChallenge,
        })
      },
    })
    attestationChallenge = parResult.attestationChallenge

    pushedAuthorizationRequest = {
      request_uri: parResult.pushedAuthorizationResponse.request_uri,
      client_id: authorizationRequest.client_id,
    }

    if (options.dpop && parResult.dpopNonce) {
      dpop = {
        ...options.dpop,
        nonce: parResult.dpopNonce,
      }
    }
  } else {
    // If not using PAR but dpop we include the `dpop_jkt` option
    if (options.dpop) {
      authorizationRequest.dpop_jkt = await calculateJwkThumbprint({
        hashAlgorithm: 'sha-256',
        hashCallback: options.callbacks.hash,
        jwk: options.dpop.signer.publicJwk,
      })
    }
  }

  const authorizationRequestUrl = `${authorizationServerMetadata.authorization_endpoint}?${objectToQueryParams(pushedAuthorizationRequest ?? authorizationRequest).toString()}`
  return {
    authorizationRequestUrl,
    pkce,
    dpop,
    attestationChallenge,
  }
}

interface PushAuthorizationRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  pushedAuthorizationRequestEndpoint: string
  authorizationRequest: AuthorizationRequest

  /**
   * Headers to include in the PAR request
   */
  headers?: Record<string, unknown>

  /**
   * Client Attestation challenge of the server, passed to the client authentication
   */
  attestationChallenge?: string

  callbacks: Pick<CallbackContext, 'fetch' | 'fetchLimits' | 'clientAuthentication'>
}

async function pushAuthorizationRequest(options: PushAuthorizationRequestOptions) {
  const fetchWithZod = createZodFetcher(options.callbacks, 'pushedAuthorizationRequest')

  if (options.authorizationRequest.request_uri) {
    throw new Oauth2Error(
      `Authorization request contains 'request_uri' parameter. This is not allowed for pushed authorization requests.`
    )
  }

  const headers = new Headers({
    ...options.headers,
    'Content-Type': CommonMediaTypes.XWwwFormUrlencoded,
  })

  // NOTE: this will be called again if we need to retry with a dpop nonce or client attestation challenge.
  // Probably have to think about caching it in some way.
  // Apply client authentication
  await options.callbacks.clientAuthentication({
    url: options.pushedAuthorizationRequestEndpoint,
    method: 'POST',
    authorizationServerMetadata: options.authorizationServerMetadata,
    body: options.authorizationRequest,
    contentType: CommonMediaTypes.XWwwFormUrlencoded,
    headers,
    attestationChallenge: options.attestationChallenge,
  })

  const { response, result } = await fetchWithZod(
    zPushedAuthorizationResponse,
    CommonMediaTypes.Json,
    options.pushedAuthorizationRequestEndpoint,
    {
      method: 'POST',
      body: objectToQueryParams(options.authorizationRequest).toString(),
      headers,
    }
  )

  if (!response.ok || !result) {
    const parErrorResponse = zOauth2ErrorResponse.safeParse(
      await response
        .clone()
        .json()
        .catch(() => null)
    )
    if (parErrorResponse.success) {
      throw new Oauth2ClientErrorResponseError(
        `Unable to push authorization request to '${options.pushedAuthorizationRequestEndpoint}'. Received response with status ${response.status}`,
        parErrorResponse.data,
        response
      )
    }

    throw new InvalidFetchResponseError(
      `Unable to push authorization request to '${options.pushedAuthorizationRequestEndpoint}'. Received response with status ${response.status}`,
      await response.clone().text(),
      response
    )
  }

  if (!result.success) {
    throw new ValidationError('Error validating pushed authorization response', { issues: result.issues })
  }

  const dpopNonce = extractDpopNonceFromHeaders(response.headers)
  return {
    dpopNonce,
    attestationChallenge:
      extractClientAttestationChallengeFromHeaders(response.headers) ?? options.attestationChallenge,
    pushedAuthorizationResponse: result.data,
  }
}
