import type { Jwk } from '@owf/jose'
import type { CallbackContext } from '../callbacks'
import { type VerifiedClientAttestationJwt, verifyClientAttestation } from '../client-attestation/client-attestation'
import type { VerifiedClientAttestationPopJwt } from '../client-attestation/client-attestation-pop'
import {
  oauthClientAttestationHeader,
  oauthClientAttestationPopHeader,
} from '../client-attestation/z-client-attestation'
import type { RequestLike } from '../common/z-common'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { type DpopVerificationOptions, verifyDpopJwt } from '../dpop/dpop'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import type { AuthorizationServerMetadata } from '../metadata/authorization-server/z-authorization-server-metadata'

export interface VerifyAuthorizationRequestDpop extends DpopVerificationOptions {
  /**
   * Whether dpop is required.
   */
  required?: boolean

  /**
   * The dpop jwt from the pushed or interactive authorization request.
   *
   * If dpop is required, at least one of `jwt` or `jwkThumbprint` MUST
   * be provided. If both are provided, the jwk thumbprints are matched
   */
  jwt?: string

  /**
   * The jwk thumbprint as provided in the `dpop_jkt` parameter.
   *
   * If dpop is required, at least one of `jwt` or `jwkThumbprint` MUST
   * be provided. If both are provided, the jwk thumbprints are matched
   */
  jwkThumbprint?: string
}

export interface VerifyAuthorizationRequestClientAttestation {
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
   * The expected JWK thumbprint of the client instance key (the `cnf` key of the client attestation), for example
   * from an earlier request of the same authorization session. A client attestation is required when this is set.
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

export interface VerifyAuthorizationRequestReturn {
  dpop?: {
    /**
     * base64url encoding of the JWK SHA-256 Thumbprint (according to [RFC7638])
     * of the DPoP public key (in JWK format).
     *
     * This will always be returned if dpop is used for the PAR endpoint
     */
    jwkThumbprint: string

    /**
     * The JWK will be returned if a DPoP proof was provided in the header.
     */
    jwk?: Jwk
  }

  /**
   * The verified client attestation if any were provided.
   */
  clientAttestation?: {
    clientAttestation: VerifiedClientAttestationJwt
    clientAttestationPop: VerifiedClientAttestationPopJwt
  }
}

export interface VerifyAuthorizationRequestOptions {
  authorizationServerMetadata: AuthorizationServerMetadata

  authorizationRequest: {
    client_id?: string
    redirect_uri?: string

    /**
     * Must be one of the `response_types_supported` of the authorization server metadata, if both are provided.
     */
    response_type?: string
  }
  request: RequestLike

  /**
   * The redirect URIs registered for the client. If provided, the `redirect_uri` of the authorization request MUST
   * exactly match one of them (RFC 9700 §2.1 and §4.1.3), and it can only be left out if a single redirect URI is
   * registered (RFC 6749 §3.1.2.3).
   *
   * The authorization server MUST validate the `redirect_uri` against the registered redirect URIs of the client
   * before it redirects to it, either with this option or itself. On an error the authorization server MUST NOT
   * redirect to the `redirect_uri` (RFC 6749 §4.1.2.1).
   */
  allowedRedirectUris?: string[]

  dpop?: VerifyAuthorizationRequestDpop
  clientAttestation?: VerifyAuthorizationRequestClientAttestation

  /**
   * Date to use for expiration. If not provided current date will be used.
   */
  now?: Date

  callbacks: Pick<CallbackContext, 'hash' | 'verifyJws'>
}

// TODO: verify the request against the metadata
export async function verifyAuthorizationRequest(
  options: VerifyAuthorizationRequestOptions
): Promise<VerifyAuthorizationRequestReturn> {
  if (options.allowedRedirectUris) {
    verifyAuthorizationRequestRedirectUri(options.authorizationRequest.redirect_uri, options.allowedRedirectUris)
  }

  verifyAuthorizationRequestResponseType(
    options.authorizationRequest.response_type,
    options.authorizationServerMetadata.response_types_supported
  )

  const dpopResult = options.dpop
    ? await verifyAuthorizationRequestDpop(
        options.dpop,
        options.authorizationServerMetadata,
        options.request,
        options.callbacks,
        options.now
      )
    : undefined

  const clientAttestationResult = options.clientAttestation
    ? await verifyAuthorizationRequestClientAttestation(
        options.clientAttestation,
        options.authorizationServerMetadata,
        options.callbacks,
        dpopResult?.jwkThumbprint,
        options.now,
        options.authorizationRequest.client_id
      )
    : undefined

  return {
    dpop: dpopResult?.jwkThumbprint
      ? {
          jwkThumbprint: dpopResult.jwkThumbprint,
          jwk: dpopResult.jwk,
        }
      : undefined,
    clientAttestation: clientAttestationResult,
  }
}

export function verifyAuthorizationRequestRedirectUri(redirectUri: string | undefined, allowedRedirectUris: string[]) {
  if (redirectUri === undefined) {
    if (allowedRedirectUris.length === 1) return

    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `Missing required 'redirect_uri' in authorization request`,
    })
  }

  // RFC 9700 §4.1.3: simple string comparison (RFC 3986 §6.2.1), no pattern or prefix matching
  if (!allowedRedirectUris.includes(redirectUri)) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `The 'redirect_uri' is not registered for the client`,
    })
  }
}

export function verifyAuthorizationRequestResponseType(responseType?: string, responseTypesSupported?: string[]) {
  if (responseType === undefined || !responseTypesSupported) return

  // RFC 6749 §3.1.1: the order of the space-delimited values does not matter
  const normalize = (value: string) => value.split(' ').sort().join(' ')
  if (!responseTypesSupported.map(normalize).includes(normalize(responseType))) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.UnsupportedResponseType,
      error_description: `The 'response_type' is not supported. Supported response types are: ${responseTypesSupported.join(', ')}`,
    })
  }
}

async function verifyAuthorizationRequestClientAttestation(
  options: VerifyAuthorizationRequestClientAttestation,
  authorizationServerMetadata: AuthorizationServerMetadata,
  callbacks: Pick<CallbackContext, 'verifyJws' | 'hash'>,
  dpopJwkThumbprint?: string,
  now?: Date,
  requestClientId?: string
) {
  if (!options.clientAttestationJwt || !options.clientAttestationPopJwt) {
    if (
      !options.required &&
      !options.expectedConfirmationJwkThumbprint &&
      !options.clientAttestationJwt &&
      !options.clientAttestationPopJwt
    ) {
      return undefined
    }

    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: `Missing required client attestation parameters in pushed authorization request. Make sure to provide the '${oauthClientAttestationHeader}' and '${oauthClientAttestationPopHeader}' header values.`,
    })
  }

  const verifiedClientAttestation = await verifyClientAttestation({
    authorizationServer: authorizationServerMetadata.issuer,
    callbacks,
    clientAttestationJwt: options.clientAttestationJwt,
    clientAttestationPopJwt: options.clientAttestationPopJwt,
    // Ensure the client id matches with the client id provided in the authorization request
    expectedClientId: requestClientId,
    expectedConfirmationJwkThumbprint: options.expectedConfirmationJwkThumbprint,
    expectedChallenge: options.expectedChallenge,
    now,
    allowedSkewInSeconds: options.allowedSkewInSeconds,
  })

  if (options.ensureConfirmationKeyMatchesDpopKey && dpopJwkThumbprint) {
    if (verifiedClientAttestation.clientAttestation.confirmationJwkThumbprint !== dpopJwkThumbprint) {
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

  return verifiedClientAttestation
}

async function verifyAuthorizationRequestDpop(
  options: VerifyAuthorizationRequestDpop,
  authorizationServerMetadata: AuthorizationServerMetadata,
  request: RequestLike,
  callbacks: Pick<CallbackContext, 'verifyJws' | 'hash'>,
  now?: Date
) {
  if (options.required && !options.jwt && !options.jwkThumbprint) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidDpopProof,
      error_description: `Missing required DPoP parameters in authorization request. Either DPoP header or 'dpop_jkt' is required.`,
    })
  }

  const verifyDpopResult = options.jwt
    ? await verifyDpopJwt({
        callbacks,
        dpopJwt: options.jwt,
        request,
        allowedSigningAlgs: options.allowedSigningAlgs ?? authorizationServerMetadata.dpop_signing_alg_values_supported,
        expectedNonce: options.expectedNonce,
        maxProofAgeSeconds: options.maxProofAgeSeconds,
        allowedSkewInSeconds: options.allowedSkewInSeconds,
        assertJtiUniqueness: options.assertJtiUniqueness,
        now,
      })
    : undefined

  if (options.jwkThumbprint && verifyDpopResult && options.jwkThumbprint !== verifyDpopResult.jwkThumbprint) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidDpopProof,
      error_description: `DPoP jwk thumbprint does not match with 'dpop_jkt' provided in authorization request`,
    })
  }

  return {
    jwk: verifyDpopResult?.header.jwk,
    jwkThumbprint: verifyDpopResult?.jwkThumbprint ?? options.jwkThumbprint,
  }
}
