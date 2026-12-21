import { IdentityError } from '@owf/identity-common'
import { JoseError, type Jwk } from '@owf/jose'
import type { CallbackContext } from '../callbacks'
import {
  type VerifiedClientAttestationJwt,
  verifyClientAttestation,
  verifyClientAttestationJwt,
} from '../client-attestation/client-attestation'
import type { VerifiedClientAttestationPopJwt } from '../client-attestation/client-attestation-pop'
import {
  oauthClientAttestationHeader,
  oauthClientAttestationPopHeader,
} from '../client-attestation/z-client-attestation'
import { SupportedClientAuthenticationMethod } from '../client-authentication'
import type { RequestLike } from '../common/z-common'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { type DpopVerificationOptions, verifyDpopJwt } from '../dpop/dpop'
import { Oauth2Error } from '../error/Oauth2Error'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import type { AuthorizationServerMetadata } from '../metadata/authorization-server/z-authorization-server-metadata'
import { type PkceCodeChallengeMethod, verifyPkce } from '../pkce'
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

export interface VerifyAccessTokenRequestClientAttestation {
  /**
   * Whether client attestation is required.
   */
  required?: boolean

  /**
   * Whether to ensure that the key used in client attestation confirmation
   * is the same key used for DPoP. This only has effect if both DPoP and client
   * attestations are present.
   *
   * @default false
   */
  ensureConfirmationKeyMatchesDpopKey?: boolean

  clientAttestationJwt?: string
  clientAttestationPopJwt?: string

  /**
   * The challenge the authorization server issued, which the `challenge` of the client attestation PoP must
   * equal (draft 09 §6). If not provided the challenge won't be validated.
   */
  expectedChallenge?: string

  /**
   * The expected client id that is bound to the authorization session, and can be used to match the client id
   * provided in the authorization request to the client used for the access token request.
   */
  expectedClientId?: string

  /**
   * The expected JWK thumbprint of the client instance key (the `cnf` key of the client attestation) that is bound
   * to the authorization session or refresh token. Refresh tokens issued to a client instance MUST be bound to its
   * client instance key (draft-ietf-oauth-attestation-based-client-auth, section 10.3), and other requests of a
   * session can be bound to it as well. A client attestation is required when this is set.
   */
  expectedConfirmationJwkThumbprint?: string

  /**
   * Allowed skew time in seconds for validity of the client attestation and client attestation pop
   * jwts. Used for `exp`, `nbf` and `iat` verification.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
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

  clientAttestation?: {
    clientAttestation: VerifiedClientAttestationJwt
    /**
     * Absent for the DPoP-bound `attest_jwt_client_auth_dpop` method (draft 09), where the verified
     * DPoP proof serves as the Client Attestation PoP.
     */
    clientAttestationPop?: VerifiedClientAttestationPopJwt
  }
}

export interface VerifyPreAuthorizedCodeAccessTokenRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  grant: ParsedAccessTokenPreAuthorizedCodeRequestGrant
  accessTokenRequest: AccessTokenRequest
  request: RequestLike

  expectedPreAuthorizedCode: string
  expectedTxCode?: string

  clientAttestation?: VerifyAccessTokenRequestClientAttestation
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

  const clientAttestationResult = options.clientAttestation
    ? await verifyAccessTokenRequestClientAttestation(
        options.clientAttestation,
        options.authorizationServerMetadata,
        options.callbacks,
        dpopResult?.jwkThumbprint,
        options.now
      )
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

  return { dpop: dpopResult, clientAttestation: clientAttestationResult }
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

  clientAttestation?: VerifyAccessTokenRequestClientAttestation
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

  const clientAttestationResult = options.clientAttestation
    ? await verifyAccessTokenRequestClientAttestation(
        options.clientAttestation,
        options.authorizationServerMetadata,
        options.callbacks,
        dpopResult?.jwkThumbprint,
        options.now
      )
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

  return { dpop: dpopResult, clientAttestation: clientAttestationResult }
}

export interface VerifyRefreshTokenAccessTokenRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  grant: ParsedAccessTokenRefreshTokenRequestGrant
  accessTokenRequest: AccessTokenRequest
  request: RequestLike

  expectedRefreshToken: string

  clientAttestation?: VerifyAccessTokenRequestClientAttestation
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

  const clientAttestationResult = options.clientAttestation
    ? await verifyAccessTokenRequestClientAttestation(
        options.clientAttestation,
        options.authorizationServerMetadata,
        options.callbacks,
        dpopResult?.jwkThumbprint,
        options.now
      )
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

  return { dpop: dpopResult, clientAttestation: clientAttestationResult }
}

export interface VerifyClientCredentialsAccessTokenRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  request: RequestLike

  clientAttestation?: VerifyAccessTokenRequestClientAttestation
  dpop?: VerifyAccessTokenRequestDpop

  now?: Date

  callbacks: Pick<CallbackContext, 'hash' | 'verifyJws'>
}

/**
 * Verify the DPoP proof and client attestation of a client credentials access token request.
 *
 * The client must authenticate for this grant (RFC 6749 Section 4.4.2). Set `clientAttestation.required` when clients
 * authenticate with a client attestation, otherwise authenticate the client yourself, for example with its client
 * secret. Check as well that the client may use this grant (`unauthorized_client`, RFC 6749 Section 5.2).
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

  const clientAttestationResult = options.clientAttestation
    ? await verifyAccessTokenRequestClientAttestation(
        options.clientAttestation,
        options.authorizationServerMetadata,
        options.callbacks,
        dpopResult?.jwkThumbprint,
        options.now
      )
    : undefined

  return { dpop: dpopResult, clientAttestation: clientAttestationResult }
}

async function verifyAccessTokenRequestClientAttestation(
  options: VerifyAccessTokenRequestClientAttestation,
  authorizationServerMetadata: AuthorizationServerMetadata,
  callbacks: Pick<CallbackContext, 'verifyJws' | 'hash'>,
  dpopJwkThumbprint?: string,
  now?: Date
) {
  if (!options.clientAttestationJwt) {
    if (!options.required && !options.expectedConfirmationJwkThumbprint && !options.clientAttestationPopJwt) {
      return undefined
    }

    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: `Missing required client attestation parameters in access token request. Make sure to provide the '${oauthClientAttestationHeader}' and '${oauthClientAttestationPopHeader}' header values.`,
    })
  }

  // DPoP-bound method (`attest_jwt_client_auth_dpop`, draft 09 §5.2): the client attestation is present
  // without a separate PoP header; the DPoP proof serves as the Client Attestation PoP.
  if (!options.clientAttestationPopJwt) {
    return verifyAccessTokenRequestClientAttestationDpop(
      { ...options, clientAttestationJwt: options.clientAttestationJwt },
      authorizationServerMetadata,
      callbacks,
      dpopJwkThumbprint,
      now
    )
  }

  const verifiedClientAttestation = await verifyClientAttestation({
    authorizationServer: authorizationServerMetadata.issuer,
    callbacks,
    clientAttestationJwt: options.clientAttestationJwt,
    clientAttestationPopJwt: options.clientAttestationPopJwt,
    expectedClientId: options.expectedClientId,
    expectedConfirmationJwkThumbprint: options.expectedConfirmationJwkThumbprint,
    expectedChallenge: options.expectedChallenge,
    now,
    allowedSkewInSeconds: options.allowedSkewInSeconds,
  })

  if (options.ensureConfirmationKeyMatchesDpopKey && dpopJwkThumbprint) {
    assertConfirmationKeyMatchesDpopKey(
      verifiedClientAttestation.clientAttestation.confirmationJwkThumbprint,
      dpopJwkThumbprint
    )
  }

  return verifiedClientAttestation
}

async function verifyAccessTokenRequestClientAttestationDpop(
  options: VerifyAccessTokenRequestClientAttestation & { clientAttestationJwt: string },
  authorizationServerMetadata: AuthorizationServerMetadata,
  callbacks: Pick<CallbackContext, 'verifyJws' | 'hash'>,
  dpopJwkThumbprint?: string,
  now?: Date
) {
  // Hardening: if the authorization server advertises client authentication methods but not the
  // DPoP-bound method, reject. Advertising is only SHOULD in draft 09 §8, so an absent list is allowed.
  const supportedMethods = authorizationServerMetadata.token_endpoint_auth_methods_supported
  if (supportedMethods && !supportedMethods.includes(SupportedClientAuthenticationMethod.ClientAttestationJwtDpop)) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: `The authorization server does not support the '${SupportedClientAuthenticationMethod.ClientAttestationJwtDpop}' client authentication method.`,
    })
  }

  // The DPoP proof is the Client Attestation PoP in this method, so a valid DPoP proof is required.
  if (!dpopJwkThumbprint) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: `Client attestation provided without an '${oauthClientAttestationPopHeader}' header, but no valid DPoP proof is present. The '${SupportedClientAuthenticationMethod.ClientAttestationJwtDpop}' method requires a DPoP proof.`,
    })
  }

  let clientAttestation: VerifiedClientAttestationJwt
  try {
    clientAttestation = await verifyClientAttestationJwt({
      callbacks,
      clientAttestationJwt: options.clientAttestationJwt,
      expectedClientId: options.expectedClientId,
      expectedConfirmationJwkThumbprint: options.expectedConfirmationJwkThumbprint,
      now,
      allowedSkewInSeconds: options.allowedSkewInSeconds,
    })
  } catch (error) {
    // Covers Oauth2Error, the jose errors and a ValidationError for a malformed client attestation. A wrong
    // option, such as a negative skew, is a mistake of the server, not of the client.
    if (error instanceof IdentityError && !(error instanceof JoseError && error.findIssue('invalid_argument'))) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidClient,
          error_description: `Error verifying client attestation. ${error.message}`,
        },
        { status: 401, cause: error }
      )
    }
    throw error
  }

  // draft 09 §7.3: the DPoP public key MUST match the `cnf` JWK of the Client Attestation. This is
  // mandatory for the DPoP-bound method (not gated on `ensureConfirmationKeyMatchesDpopKey`).
  assertConfirmationKeyMatchesDpopKey(clientAttestation.confirmationJwkThumbprint, dpopJwkThumbprint)

  return { clientAttestation }
}

function assertConfirmationKeyMatchesDpopKey(confirmationJwkThumbprint: string, dpopJwkThumbprint: string) {
  if (confirmationJwkThumbprint !== dpopJwkThumbprint) {
    throw new Oauth2ServerErrorResponseError(
      {
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description:
          'Expected the DPoP JWK thumbprint value to match the JWK thumbprint of the client attestation confirmation JWK. Ensure both DPoP and client attestation use the same key.',
      },
      {
        status: 401,
      }
    )
  }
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
