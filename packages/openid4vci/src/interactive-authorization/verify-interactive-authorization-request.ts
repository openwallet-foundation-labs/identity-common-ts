import {
  Oauth2ErrorCodes,
  Oauth2ServerErrorResponseError,
  type VerifiedJarRequest,
  type VerifyAuthorizationRequestDpop,
  type VerifyAuthorizationRequestOptions,
  type VerifyAuthorizationRequestReturn,
  verifyAuthorizationRequest,
  verifyJarRequest,
} from '@openid4vc/oauth2'
import type { JwsSigner } from '@owf/jose'
import type {
  InteractiveAuthorizationFollowUpRequest,
  InteractiveAuthorizationInitialRequest,
} from './z-interactive-authorization.js'

export interface VerifyInteractiveAuthorizationInitialRequestReturn extends VerifyAuthorizationRequestReturn {
  /**
   * The verified JAR request, if `interactiveAuthorizationRequestJwt` was provided
   */
  jar?: VerifiedJarRequest
}

export interface VerifyInteractiveAuthorizationInitialRequestOptions
  extends Omit<VerifyAuthorizationRequestOptions, 'authorizationRequest'> {
  /**
   * The parsed interactive authorization request to verify
   * Can be initial request or JAR request, but not a follow-up request
   */
  interactiveAuthorizationRequest: InteractiveAuthorizationInitialRequest

  /**
   * The interactive authorization request JWT to verify. If this value was returned from `parseInteractiveAuthorizationRequest`
   * you MUST provide this value to ensure the JWT is verified.
   */
  interactiveAuthorizationRequestJwt?: {
    jwt: string
    signer: JwsSigner
  }

  /**
   * Allowed clock skew in seconds for the `exp`, `nbf` and `iat` checks of the request object.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

/**
 * Verify an initial (possibly signed) Interactive Authorization Request
 *
 * This function verifies the interactive authorization request including:
 * - JAR (JWT-secured Authorization Request) signature verification (if present)
 * - Client authentication (if `clientAuthentication` is provided)
 * - DPoP binding (if present)
 * - Authorization request parameters
 *
 * @param options - Verification options
 * @returns Verification result with client authentication and DPoP info
 *
 * @example Verify initial request
 * ```ts
 * const result = await verifyInteractiveAuthorizationInitialRequest({
 *   interactiveAuthorizationRequest,
 *   request,
 *   authorizationServerMetadata,
 *   callbacks: { hash, verifyJws }
 * })
 * ```
 *
 * @example Verify JAR request
 * ```ts
 * const result = await verifyInteractiveAuthorizationInitialRequest({
 *   interactiveAuthorizationRequest,
 *   interactiveAuthorizationRequestJwt: { jwt: interactiveAuthorizationRequestJwt, signer: { ... } },
 *   request,
 *   authorizationServerMetadata,
 *   callbacks: { hash, verifyJws }
 * })
 * ```
 */
export async function verifyInteractiveAuthorizationInitialRequest(
  options: VerifyInteractiveAuthorizationInitialRequestOptions
): Promise<VerifyInteractiveAuthorizationInitialRequestReturn> {
  let jar: VerifiedJarRequest | undefined

  // Check if this is a JAR request that needs verification
  if (options.interactiveAuthorizationRequestJwt) {
    jar = await verifyJarRequest({
      authorizationRequestJwt: options.interactiveAuthorizationRequestJwt.jwt,
      jarRequestParams: options.interactiveAuthorizationRequest,
      callbacks: options.callbacks,
      jwtSigner: options.interactiveAuthorizationRequestJwt.signer,
      now: options.now,
      allowedSkewInSeconds: options.allowedSkewInSeconds,
    })
  }

  const { clientAuthentication, dpop } = await verifyAuthorizationRequest({
    ...options,
    authorizationRequest: options.interactiveAuthorizationRequest,
  })

  return {
    dpop,
    clientAuthentication,
    jar,
  }
}

export interface VerifyInteractiveAuthorizationFollowUpRequestOptions
  extends Omit<VerifyAuthorizationRequestOptions, 'authorizationRequest' | 'allowedRedirectUris' | 'dpop'> {
  /**
   * The parsed follow-up request to verify
   */
  interactiveAuthorizationRequest: InteractiveAuthorizationFollowUpRequest

  /**
   * The client id of the initial request of the `auth_session`. The client authentication, and the `client_id`
   * of the follow-up request if it has one, must be of this client.
   */
  expectedClientId: string

  dpop?: Omit<VerifyAuthorizationRequestDpop, 'jwkThumbprint'> & {
    /**
     * The JWK thumbprint of the DPoP key bound to the `auth_session`. A DPoP proof signed with this key is required
     * when this is set.
     */
    expectedJwkThumbprint?: string
  }
}

/**
 * Verify a follow-up Interactive Authorization Request
 *
 * The client authenticates in every request of an `auth_session`, so this verifies the client authentication and
 * the DPoP proof against the client and the keys of the initial request:
 * - pass `clientAuthentication.expectedConfirmationJwkThumbprint` if the initial request had a client attestation
 * - pass `dpop.expectedJwkThumbprint` if the initial request was bound to a DPoP key
 *
 * It does not verify the `auth_session`, the `openid4vp_response` or the `code_verifier`.
 *
 * @throws {Oauth2ServerErrorResponseError} if the verification fails
 *
 * @example
 * ```ts
 * const result = await verifyInteractiveAuthorizationFollowUpRequest({
 *   interactiveAuthorizationRequest,
 *   request,
 *   authorizationServerMetadata,
 *   expectedClientId: session.clientId,
 *   clientAuthentication: {
 *     ...clientAuthentication,
 *     allowedMethods: [session.clientAuthenticationMethod],
 *     expectedConfirmationJwkThumbprint: session.clientAttestationJwkThumbprint,
 *   },
 *   dpop: { ...dpop, expectedJwkThumbprint: session.dpopJwkThumbprint },
 *   callbacks: { hash, verifyJws }
 * })
 * ```
 */
export async function verifyInteractiveAuthorizationFollowUpRequest(
  options: VerifyInteractiveAuthorizationFollowUpRequestOptions
): Promise<VerifyAuthorizationRequestReturn> {
  const { interactiveAuthorizationRequest, expectedClientId, dpop, ...rest } = options

  if (
    interactiveAuthorizationRequest.client_id !== undefined &&
    interactiveAuthorizationRequest.client_id !== expectedClientId
  ) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: `The 'client_id' does not match the client of the 'auth_session'`,
    })
  }

  // `verifyAuthorizationRequest` accepts a thumbprint without a proof, as an initial request can have only `dpop_jkt`.
  // Here the thumbprint is of the session, so it does not show that the client has the key.
  if ((dpop?.required || dpop?.expectedJwkThumbprint) && !dpop.jwt) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidDpopProof,
      error_description: 'Missing required DPoP proof in follow-up interactive authorization request',
    })
  }

  const result = await verifyAuthorizationRequest({
    ...rest,
    authorizationRequest: { client_id: expectedClientId },
    dpop,
  })

  if (dpop?.expectedJwkThumbprint && result.dpop?.jwkThumbprint !== dpop.expectedJwkThumbprint) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidDpopProof,
      error_description: `The DPoP proof is not signed with the key bound to the 'auth_session'`,
    })
  }

  return result
}
