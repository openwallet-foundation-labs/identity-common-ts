import type { Jwk } from '@owf/jose'
import type { CallbackContext } from '../callbacks'
import { SupportedClientAuthenticationMethod } from '../client-authentication'
import type { RequestLike } from '../common/z-common'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { type DpopVerificationOptions, verifyDpopJwt } from '../dpop/dpop'
import { Oauth2Error } from '../error/Oauth2Error'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import type { AuthorizationServerMetadata } from '../metadata/authorization-server/z-authorization-server-metadata'
import { type PkceCodeChallengeMethod, verifyPkce } from '../pkce'
import {
  type VerifiedClientAuthentication,
  type VerifyRequestClientAuthentication,
  verifyClientAuthentication,
} from '../verify-client-authentication'
import type {
  ParsedAccessTokenAuthorizationCodeRequestGrant,
  ParsedAccessTokenPreAuthorizedCodeRequestGrant,
  ParsedAccessTokenRefreshTokenRequestGrant,
} from './parse-access-token-request'
import type { AccessTokenRequest } from './z-access-token'

export interface VerifyAccessTokenRequestDpop extends DpopVerificationOptions {
  /**
   * Whether dpop is required
   */
  required?: boolean

  /**
   * The dpop jwt from the access token request
   */
  jwt?: string

  /**
   * The expected jwk thumbprint, and can be used to match a dpop provided in the authorization
   * request to the dpop key used for the access token request.
   */
  expectedJwkThumbprint?: string

  /**
   * Expected nonce in the dpop proof. If not provided the nonce won't be validated.
   *
   * For the DPoP-bound `attest_jwt_client_auth_dpop` method (draft 09) the server-provided client
   * attestation challenge is carried in the dpop `nonce` claim, so this can be set to the issued
   * challenge to enforce it.
   */
  expectedNonce?: string
}

export interface VerifyAccessTokenRequestPkce {
  codeVerifier?: string

  codeChallenge: string
  codeChallengeMethod: PkceCodeChallengeMethod
}

export interface VerifyAccessTokenRequestReturn {
  dpop?: {
    /**
     * base64url encoding of the JWK SHA-256 Thumbprint (according to [RFC7638])
     * of the DPoP public key (in JWK format)
     */
    jwkThumbprint: string

    jwk: Jwk
  }

  /**
   * The verified client authentication, if the `clientAuthentication` option was provided.
   */
  clientAuthentication?: VerifiedClientAuthentication
}

export interface VerifyPreAuthorizedCodeAccessTokenRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  grant: ParsedAccessTokenPreAuthorizedCodeRequestGrant
  accessTokenRequest: AccessTokenRequest
  request: RequestLike

  expectedPreAuthorizedCode: string
  expectedTxCode?: string

  /**
   * The client authentication from the parsed request, and how to verify it. If not provided, the client authentication
   * of the request is not verified.
   */
  clientAuthentication?: VerifyRequestClientAuthentication
  dpop?: VerifyAccessTokenRequestDpop
  pkce?: VerifyAccessTokenRequestPkce

  preAuthorizedCodeExpiresAt?: Date
  now?: Date

  callbacks: Pick<CallbackContext, 'hash' | 'verifyJws'>
}

export async function verifyPreAuthorizedCodeAccessTokenRequest(
  options: VerifyPreAuthorizedCodeAccessTokenRequestOptions
): Promise<VerifyAccessTokenRequestReturn> {
  await verifyAccessTokenRequestPkce(options.pkce, options.accessTokenRequest, options.callbacks)

  const dpopResult = options.dpop
    ? await verifyAccessTokenRequestDpop(
        options.dpop,
        options.authorizationServerMetadata,
        options.request,
        options.callbacks,
        options.now
      )
    : undefined

  const clientAuthentication = options.clientAuthentication
    ? await verifyClientAuthentication({
        clientAuthentication: options.clientAuthentication,
        authorizationServerMetadata: options.authorizationServerMetadata,
        dpop: dpopResult,
        now: options.now,
        callbacks: options.callbacks,
      })
    : undefined

  if (options.grant.preAuthorizedCode !== options.expectedPreAuthorizedCode) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidGrant,
      error_description: `Invalid 'pre-authorized_code' provided`,
    })
  }

  if (options.grant.txCode !== options.expectedTxCode) {
    // If they do not match there is an error
    // No tx_code was expected, but it was in the request
    if (!options.expectedTxCode) {
      // not expected but provided
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `Request contains 'tx_code' that was not expected`,
      })
    }

    // tx_code was expected but not provided
    if (!options.grant.txCode) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `Missing required 'tx_code' in request`,
      })
    }

    // tx_code was expected and provided, but wrong
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidGrant,
      error_description: `Invalid 'tx_code' provided`,
    })
  }

  if (options.preAuthorizedCodeExpiresAt) {
    const now = options.now ?? new Date()

    if (now.getTime() > options.preAuthorizedCodeExpiresAt.getTime()) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidGrant,
          error_description: `Expired 'pre-authorized_code' provided`,
        },
        {
          internalMessage: `The provided 'pre-authorized_code' in the request expired at '${options.preAuthorizedCodeExpiresAt.getTime()}', now is '${now.getTime()}'`,
        }
      )
    }
  }

  return { dpop: dpopResult, clientAuthentication }
}

export interface VerifyAuthorizationCodeAccessTokenRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  grant: ParsedAccessTokenAuthorizationCodeRequestGrant
  accessTokenRequest: AccessTokenRequest
  request: RequestLike

  expectedCode: string

  /**
   * The `redirect_uri` of the authorization request the code was issued for. If provided, the access token request
   * MUST contain an identical `redirect_uri` (RFC 6749 §4.1.3). Provide it whenever the authorization request
   * contained a `redirect_uri`.
   */
  expectedRedirectUri?: string

  /**
   * The client authentication from the parsed request, and how to verify it. If not provided, the client authentication
   * of the request is not verified.
   */
  clientAuthentication?: VerifyRequestClientAuthentication
  dpop?: VerifyAccessTokenRequestDpop
  pkce?: VerifyAccessTokenRequestPkce

  codeExpiresAt?: Date
  now?: Date

  callbacks: Pick<CallbackContext, 'hash' | 'verifyJws'>
}

export async function verifyAuthorizationCodeAccessTokenRequest(
  options: VerifyAuthorizationCodeAccessTokenRequestOptions
): Promise<VerifyAccessTokenRequestReturn> {
  await verifyAccessTokenRequestPkce(options.pkce, options.accessTokenRequest, options.callbacks)

  const dpopResult = options.dpop
    ? await verifyAccessTokenRequestDpop(
        options.dpop,
        options.authorizationServerMetadata,
        options.request,
        options.callbacks,
        options.now
      )
    : undefined

  const clientAuthentication = options.clientAuthentication
    ? await verifyClientAuthentication({
        clientAuthentication: options.clientAuthentication,
        authorizationServerMetadata: options.authorizationServerMetadata,
        dpop: dpopResult,
        now: options.now,
        callbacks: options.callbacks,
      })
    : undefined

  if (options.grant.code !== options.expectedCode) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidGrant,
      error_description: `Invalid 'code' provided`,
    })
  }

  // RFC 6749 §4.1.3: the redirect_uri must be present and identical if the authorization request included one
  if (
    options.expectedRedirectUri !== undefined &&
    options.accessTokenRequest.redirect_uri !== options.expectedRedirectUri
  ) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidGrant,
      error_description: options.accessTokenRequest.redirect_uri
        ? `Invalid 'redirect_uri' provided, it does not match the 'redirect_uri' of the authorization request`
        : `Missing required 'redirect_uri' in access token request`,
    })
  }

  if (options.codeExpiresAt) {
    const now = options.now ?? new Date()

    if (now.getTime() > options.codeExpiresAt.getTime()) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidGrant,
          error_description: `Expired 'code' provided`,
        },
        {
          internalMessage: `The provided 'code' in the request expired at '${options.codeExpiresAt.getTime()}', now is '${now.getTime()}'`,
        }
      )
    }
  }

  return { dpop: dpopResult, clientAuthentication }
}

export interface VerifyRefreshTokenAccessTokenRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  grant: ParsedAccessTokenRefreshTokenRequestGrant
  accessTokenRequest: AccessTokenRequest
  request: RequestLike

  expectedRefreshToken: string

  /**
   * The client authentication from the parsed request, and how to verify it. If not provided, the client authentication
   * of the request is not verified.
   */
  clientAuthentication?: VerifyRequestClientAuthentication
  dpop?: VerifyAccessTokenRequestDpop
  pkce?: VerifyAccessTokenRequestPkce

  refreshTokenExpiresAt?: Date
  now?: Date

  callbacks: Pick<CallbackContext, 'hash' | 'verifyJws'>
}

export async function verifyRefreshTokenAccessTokenRequest(
  options: VerifyRefreshTokenAccessTokenRequestOptions
): Promise<VerifyAccessTokenRequestReturn> {
  await verifyAccessTokenRequestPkce(options.pkce, options.accessTokenRequest, options.callbacks)

  const dpopResult = options.dpop
    ? await verifyAccessTokenRequestDpop(
        options.dpop,
        options.authorizationServerMetadata,
        options.request,
        options.callbacks,
        options.now
      )
    : undefined

  const clientAuthentication = options.clientAuthentication
    ? await verifyClientAuthentication({
        clientAuthentication: options.clientAuthentication,
        authorizationServerMetadata: options.authorizationServerMetadata,
        dpop: dpopResult,
        now: options.now,
        callbacks: options.callbacks,
      })
    : undefined

  if (options.grant.refreshToken !== options.expectedRefreshToken) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidGrant,
      error_description: `Invalid 'refresh_token' provided`,
    })
  }

  if (options.refreshTokenExpiresAt) {
    const now = options.now ?? new Date()

    if (now.getTime() > options.refreshTokenExpiresAt.getTime()) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidGrant,
          error_description: `Expired 'refresh_token' provided`,
        },
        {
          internalMessage: `The provided 'refresh_token' in the request expired at '${options.refreshTokenExpiresAt.getTime()}', now is '${now.getTime()}'`,
        }
      )
    }
  }

  return { dpop: dpopResult, clientAuthentication }
}

export interface VerifyClientCredentialsAccessTokenRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  request: RequestLike

  /**
   * The client authentication from the parsed request, and how to verify it. If not provided, the client authentication
   * of the request is not verified.
   */
  clientAuthentication?: VerifyRequestClientAuthentication
  dpop?: VerifyAccessTokenRequestDpop

  now?: Date

  callbacks: Pick<CallbackContext, 'hash' | 'verifyJws'>
}

/**
 * Verify the DPoP proof and client authentication of a client credentials access token request.
 *
 * The client must authenticate for this grant (RFC 6749 Section 4.4.2), so the methods `none` and `anonymous` are always
 * rejected. If you leave out `clientAuthentication`, authenticate the client yourself. Check as well that the client may
 * use this grant (`unauthorized_client`, RFC 6749 Section 5.2).
 */
export async function verifyClientCredentialsAccessTokenRequest(
  options: VerifyClientCredentialsAccessTokenRequestOptions
): Promise<VerifyAccessTokenRequestReturn> {
  const dpopResult = options.dpop
    ? await verifyAccessTokenRequestDpop(
        options.dpop,
        options.authorizationServerMetadata,
        options.request,
        options.callbacks,
        options.now
      )
    : undefined

  const clientAuthentication = options.clientAuthentication
    ? await verifyClientAuthentication({
        clientAuthentication: options.clientAuthentication,
        authorizationServerMetadata: options.authorizationServerMetadata,
        dpop: dpopResult,
        now: options.now,
        callbacks: options.callbacks,
      })
    : undefined

  // RFC 6749 Section 4.4: only confidential clients can use this grant
  if (
    clientAuthentication?.method === SupportedClientAuthenticationMethod.None ||
    clientAuthentication?.method === 'anonymous'
  ) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: 'The client must authenticate to use the client credentials grant',
    })
  }

  return { dpop: dpopResult, clientAuthentication }
}

async function verifyAccessTokenRequestDpop(
  options: VerifyAccessTokenRequestDpop,
  authorizationServerMetadata: AuthorizationServerMetadata,
  request: RequestLike,
  callbacks: Pick<CallbackContext, 'verifyJws' | 'hash'>,
  now?: Date
) {
  if (options.required && !options.jwt) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidDpopProof,
      error_description: 'Missing required DPoP proof',
    })
  }

  if (!options.jwt) return undefined

  const { header, jwkThumbprint } = await verifyDpopJwt({
    callbacks,
    dpopJwt: options.jwt,
    request,
    allowedSigningAlgs: options.allowedSigningAlgs ?? authorizationServerMetadata.dpop_signing_alg_values_supported,
    expectedJwkThumbprint: options.expectedJwkThumbprint,
    expectedNonce: options.expectedNonce,
    maxProofAgeSeconds: options.maxProofAgeSeconds,
    allowedSkewInSeconds: options.allowedSkewInSeconds,
    assertJtiUniqueness: options.assertJtiUniqueness,
    now,
  })

  return {
    jwk: header.jwk,
    jwkThumbprint,
  }
}

async function verifyAccessTokenRequestPkce(
  options: VerifyAccessTokenRequestPkce | undefined,
  accessTokenRequest: AccessTokenRequest,
  callbacks: Pick<CallbackContext, 'hash'>
) {
  if (!options) {
    // RFC 9700 §4.8.2: a code_verifier for a grant that is not bound to a code_challenge must be rejected,
    // otherwise a code obtained without PKCE can be injected into the flow of a client that does use PKCE
    if (accessTokenRequest.code_verifier) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidGrant,
        error_description: `Unexpected 'code_verifier' in access token request, no code challenge is bound to the grant`,
      })
    }

    return null
  }

  if (options.codeChallenge && !options.codeVerifier) {
    throw new Oauth2ServerErrorResponseError({
      // RFC 7636 §4.6: a missing code_verifier results in an invalid_grant error
      error: Oauth2ErrorCodes.InvalidGrant,
      error_description: `Missing required 'code_verifier' in access token request`,
    })
  }

  if (!options.codeVerifier) return null

  try {
    await verifyPkce({
      callbacks,
      codeChallenge: options.codeChallenge,
      codeChallengeMethod: options.codeChallengeMethod,
      codeVerifier: options.codeVerifier,
    })
  } catch (error) {
    if (error instanceof Oauth2Error) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidGrant,
          error_description: 'The code_verifier does not match the code_challenge.',
        },
        { cause: error, internalMessage: error.message }
      )
    }
    throw error
  }
}
