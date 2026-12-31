import { base64url, parseWithErrorHandling } from '@owf/identity-common'
import { type CreateAccessTokenOptions, createAccessTokenJwt } from './access-token/create-access-token'
import {
  type CreateAccessTokenResponseOptions,
  createAccessTokenResponse,
} from './access-token/create-access-token-response'
import { type ParseAccessTokenRequestOptions, parseAccessTokenRequest } from './access-token/parse-access-token-request'
import {
  type VerifyAuthorizationCodeAccessTokenRequestOptions,
  type VerifyClientCredentialsAccessTokenRequestOptions,
  type VerifyPreAuthorizedCodeAccessTokenRequestOptions,
  type VerifyRefreshTokenAccessTokenRequestOptions,
  verifyAuthorizationCodeAccessTokenRequest,
  verifyClientCredentialsAccessTokenRequest,
  verifyPreAuthorizedCodeAccessTokenRequest,
  verifyRefreshTokenAccessTokenRequest,
} from './access-token/verify-access-token-request'
import {
  type CreateAuthorizationChallengeErrorResponseOptions,
  type CreateAuthorizationChallengeResponseOptions,
  createAuthorizationChallengeErrorResponse,
  createAuthorizationChallengeResponse,
} from './authorization-challenge/create-authorization-challenge-response'
import {
  type ParseAuthorizationChallengeRequestOptions,
  parseAuthorizationChallengeRequest,
} from './authorization-challenge/parse-authorization-challenge-request'
import {
  type VerifyAuthorizationChallengeRequestOptions,
  verifyAuthorizationChallengeRequest,
} from './authorization-challenge/verify-authorization-challenge-request'
import {
  type CreatePushedAuthorizationErrorResponseOptions,
  type CreatePushedAuthorizationResponseOptions,
  createPushedAuthorizationErrorResponse,
  createPushedAuthorizationResponse,
} from './authorization-request/create-pushed-authorization-response'
import {
  type ParseAuthorizationEndpointRequestOptions,
  parseAuthorizationEndpointRequest,
} from './authorization-request/parse-authorization-endpoint-request'
import {
  type ParsePushedAuthorizationRequestOptions,
  parsePushedAuthorizationRequest,
} from './authorization-request/parse-pushed-authorization-request'
import {
  type VerifyAuthorizationEndpointRequestOptions,
  verifyAuthorizationEndpointRequest,
} from './authorization-request/verify-authorization-endpoint-request'
import {
  type VerifyPushedAuthorizationRequestOptions,
  verifyPushedAuthorizationRequest,
} from './authorization-request/verify-pushed-authorization-request'
import type { CallbackContext } from './callbacks'
import { type VerifyClientAttestationOptions, verifyClientAttestation } from './client-attestation/client-attestation'
import { Oauth2ErrorCodes } from './common/z-oauth2-error'
import { type VerifyDpopJwtOptions, verifyDpopJwt } from './dpop/dpop'
import {
  type AuthorizationServerMetadata,
  zAuthorizationServerMetadata,
} from './metadata/authorization-server/z-authorization-server-metadata'

export interface Oauth2AuthorizationServerOptions {
  /**
   * Callbacks required for the oauth2 authorization server
   */
  callbacks: Omit<CallbackContext, 'decryptJwe' | 'encryptJwe'>

  /**
   * Default allowed clock skew in seconds for the `exp`, `nbf` and `iat` checks of request objects, client
   * attestation and client attestation PoP JWTs and DPoP proofs, including the `maxProofAgeSeconds` check of
   * DPoP proofs.
   *
   * A per-call `allowedSkewInSeconds` takes precedence, including `0`.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

export class Oauth2AuthorizationServer {
  public constructor(private options: Oauth2AuthorizationServerOptions) {}

  private withDefaultSkew<T extends { allowedSkewInSeconds?: number }>(options: T | undefined) {
    if (!options) return undefined

    return {
      ...options,
      allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
    }
  }

  public createAuthorizationServerMetadata(authorizationServerMetadata: AuthorizationServerMetadata) {
    return parseWithErrorHandling(
      zAuthorizationServerMetadata,
      authorizationServerMetadata,
      'Error validating authorization server metadata'
    )
  }

  /**
   * Parse access token request and extract the grant specific properties.
   *
   * If something goes wrong, such as the grant is not supported, missing parameters, etc,
   * it will throw `Oauth2ServerErrorResponseError` containing an error response object
   * that can be returned to the client.
   */
  public parseAccessTokenRequest(options: ParseAccessTokenRequestOptions) {
    return parseAccessTokenRequest(options)
  }

  public verifyPreAuthorizedCodeAccessTokenRequest(
    options: Omit<VerifyPreAuthorizedCodeAccessTokenRequestOptions, 'callbacks'>
  ) {
    return verifyPreAuthorizedCodeAccessTokenRequest({
      ...options,
      callbacks: this.options.callbacks,
      clientAttestation: this.withDefaultSkew(options.clientAttestation),
      dpop: this.withDefaultSkew(options.dpop),
    })
  }

  public verifyAuthorizationCodeAccessTokenRequest(
    options: Omit<VerifyAuthorizationCodeAccessTokenRequestOptions, 'callbacks'>
  ) {
    return verifyAuthorizationCodeAccessTokenRequest({
      ...options,
      callbacks: this.options.callbacks,
      clientAttestation: this.withDefaultSkew(options.clientAttestation),
      dpop: this.withDefaultSkew(options.dpop),
    })
  }

  public verifyRefreshTokenAccessTokenRequest(options: Omit<VerifyRefreshTokenAccessTokenRequestOptions, 'callbacks'>) {
    return verifyRefreshTokenAccessTokenRequest({
      ...options,
      callbacks: this.options.callbacks,
      clientAttestation: this.withDefaultSkew(options.clientAttestation),
      dpop: this.withDefaultSkew(options.dpop),
    })
  }

  /**
   * Verify the DPoP proof and client attestation of a client credentials access token request.
   *
   * The client must authenticate for this grant (RFC 6749 Section 4.4.2). Set `clientAttestation.required` when clients
   * authenticate with a client attestation, otherwise authenticate the client yourself, for example with its client
   * secret. Check as well that the client may use this grant (`unauthorized_client`, RFC 6749 Section 5.2).
   */
  public verifyClientCredentialsAccessTokenRequest(
    options: Omit<VerifyClientCredentialsAccessTokenRequestOptions, 'callbacks'>
  ) {
    return verifyClientCredentialsAccessTokenRequest({
      ...options,
      callbacks: this.options.callbacks,
      clientAttestation: this.withDefaultSkew(options.clientAttestation),
      dpop: this.withDefaultSkew(options.dpop),
    })
  }

  /**
   * Create an access token response.
   *
   * The `sub` claim can be used to identify the resource owner is subsequent requests.
   * For pre-auth flow this can be the pre-authorized_code but there are no requirements
   * on the value.
   *
   * To generate a refresh token, set the `refreshToken` option to `true`. You can
   * also provide a custom refresh token string.
   */
  public async createAccessTokenResponse(
    options: Pick<
      CreateAccessTokenOptions,
      | 'expiresInSeconds'
      | 'scope'
      | 'clientId'
      | 'audience'
      | 'signer'
      | 'dpop'
      | 'authorizationServer'
      | 'now'
      | 'subject'
    > &
      Pick<CreateAccessTokenResponseOptions, 'cNonce' | 'cNonceExpiresIn'> & {
        additionalAccessTokenPayload?: CreateAccessTokenOptions['additionalPayload']
        additionalAccessTokenResponsePayload?: CreateAccessTokenResponseOptions['additionalPayload']
        refreshToken?: boolean | string
      }
  ) {
    const { jwt: accessToken } = await createAccessTokenJwt({
      audience: options.audience,
      authorizationServer: options.authorizationServer,
      callbacks: this.options.callbacks,
      expiresInSeconds: options.expiresInSeconds,
      subject: options.subject,
      scope: options.scope,
      clientId: options.clientId,
      signer: options.signer,
      dpop: options.dpop,
      now: options.now,
      additionalPayload: options.additionalAccessTokenPayload,
    })

    return createAccessTokenResponse({
      accessToken,
      refreshToken:
        typeof options.refreshToken === 'string'
          ? options.refreshToken
          : options.refreshToken
            ? base64url.encode(await this.options.callbacks.generateRandom(32))
            : undefined,
      callbacks: this.options.callbacks,
      expiresInSeconds: options.expiresInSeconds,
      tokenType: options.dpop ? 'DPoP' : 'Bearer',
      cNonce: options.cNonce,
      cNonceExpiresIn: options.cNonceExpiresIn,
      additionalPayload: options.additionalAccessTokenResponsePayload,
    })
  }

  /**
   * Parse a request to the authorization endpoint: the authorization request parameters, a request object (RFC 9101)
   * or the `request_uri` of a pushed authorization request (RFC 9126), as told by the `type` of the result.
   *
   * Only an `Oauth2AuthorizationEndpointError` may be sent to the client with a redirect, after checking its
   * `unverifiedRequest`. Any other error must be shown to the user (RFC 6749 Section 4.1.2.1).
   */
  public parseAuthorizationEndpointRequest(options: ParseAuthorizationEndpointRequestOptions) {
    return parseAuthorizationEndpointRequest(options)
  }

  /**
   * Verify a request to the authorization endpoint.
   *
   * Make sure to provide the `authorizationRequestJwt` or `pushedAuthorizationRequest` if this was returned in the
   * `parseAuthorizationEndpointRequest`.
   *
   * Only an `Oauth2AuthorizationEndpointError` may be sent to the client, by redirecting to its `redirectUri`. Any
   * other error must be shown to the user (RFC 6749 Section 4.1.2.1).
   */
  public verifyAuthorizationEndpointRequest(options: Omit<VerifyAuthorizationEndpointRequestOptions, 'callbacks'>) {
    return verifyAuthorizationEndpointRequest({
      ...options,
      callbacks: this.options.callbacks,
      allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
    })
  }

  /**
   * Parse a pushed authorization request
   */
  public async parsePushedAuthorizationRequest(options: Omit<ParsePushedAuthorizationRequestOptions, 'callbacks'>) {
    return await parsePushedAuthorizationRequest({
      ...options,
      callbacks: this.options.callbacks,
    })
  }

  /**
   * Verify pushed authorization request.
   *
   * Make sure to provide the `authorizationRequestJwt` if this was returned in the `parsePushedAuthorizationRequest`
   */
  public verifyPushedAuthorizationRequest(options: Omit<VerifyPushedAuthorizationRequestOptions, 'callbacks'>) {
    return verifyPushedAuthorizationRequest({
      ...options,
      callbacks: this.options.callbacks,
      // also the default of the DPoP proof and the client attestation
      allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
    })
  }

  public createPushedAuthorizationResponse(options: CreatePushedAuthorizationResponseOptions) {
    return createPushedAuthorizationResponse(options)
  }

  public createPushedAuthorizationErrorResponse(options: CreatePushedAuthorizationErrorResponseOptions) {
    return createPushedAuthorizationErrorResponse(options)
  }

  /**
   * Parse an authorization challenge request
   */
  public parseAuthorizationChallengeRequest(options: ParseAuthorizationChallengeRequestOptions) {
    return parseAuthorizationChallengeRequest(options)
  }

  public verifyAuthorizationChallengeRequest(options: Omit<VerifyAuthorizationChallengeRequestOptions, 'callbacks'>) {
    return verifyAuthorizationChallengeRequest({
      ...options,
      callbacks: this.options.callbacks,
      clientAttestation: this.withDefaultSkew(options.clientAttestation),
      dpop: this.withDefaultSkew(options.dpop),
    })
  }

  public createAuthorizationChallengeResponse(options: CreateAuthorizationChallengeResponseOptions) {
    return createAuthorizationChallengeResponse(options)
  }

  /**
   * Create an authorization challenge error response indicating presentation of credentials
   * using OpenID4VP is required before authorization can be granted.
   *
   * The `presentation` parameter should be an OpenID4VP authorization request url.
   * The `authSession` should be used to track the session
   */
  public createAuthorizationChallengePresentationErrorResponse(
    options: Pick<CreateAuthorizationChallengeErrorResponseOptions, 'errorDescription' | 'additionalPayload'> &
      Required<Pick<CreateAuthorizationChallengeErrorResponseOptions, 'authSession' | 'presentation'>>
  ) {
    return createAuthorizationChallengeErrorResponse({
      error: Oauth2ErrorCodes.InsufficientAuthorization,
      errorDescription: options.errorDescription,
      additionalPayload: options.additionalPayload,
      authSession: options.authSession,
      presentation: options.presentation,
    })
  }

  public createAuthorizationChallengeErrorResponse(options: CreateAuthorizationChallengeErrorResponseOptions) {
    return createAuthorizationChallengeErrorResponse(options)
  }

  public async verifyDpopJwt(options: Omit<VerifyDpopJwtOptions, 'callbacks'>) {
    return verifyDpopJwt({
      ...options,
      callbacks: this.options.callbacks,
      allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
    })
  }

  public async verifyClientAttestation(options: Omit<VerifyClientAttestationOptions, 'callbacks'>) {
    return verifyClientAttestation({
      ...options,
      callbacks: this.options.callbacks,
      allowedSkewInSeconds: options.allowedSkewInSeconds ?? this.options.allowedSkewInSeconds,
    })
  }
}
