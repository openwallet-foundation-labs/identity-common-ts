import type { FetchHeaders } from '@openid4vc/utils'
import { dateToSeconds, IdentityError, parseWithErrorHandling } from '@owf/identity-common'
import {
  calculateJwkThumbprint,
  decodeJwt,
  JoseError,
  type JwsSigner,
  jwsHeaderFromSigner,
  signJwt,
  verifyJwt,
  zCompactJwt,
} from '@owf/jose'
import type { CallbackContext } from '../callbacks'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { Oauth2Error } from '../error/Oauth2Error'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import { verifyClientAttestationPopJwt } from './client-attestation-pop'
import {
  type ClientAttestationJwtHeader,
  type ClientAttestationJwtPayload,
  oauthClientAttestationHeader,
  oauthClientAttestationPopHeader,
  zClientAttestationJwtHeader,
  zClientAttestationJwtPayload,
} from './z-client-attestation'

export interface VerifyClientAttestationJwtOptions {
  /**
   * The compact client attestation jwt.
   */
  clientAttestationJwt: string

  /**
   * Date to use for expiration. If not provided current date will be used.
   */
  now?: Date

  /**
   * Allowed skew time in seconds for validity of token. Used for `exp`, `nbf` and `iat`
   * verification.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number

  /**
   * The expected client id (the `sub` of the client attestation), for example the `client_id` of the request, or
   * the client id bound to an authorization session.
   */
  expectedClientId?: string

  /**
   * The expected JWK thumbprint of the client instance key (the `cnf` key of the client attestation), for example
   * the thumbprint bound to an authorization session or refresh token.
   */
  expectedConfirmationJwkThumbprint?: string

  /**
   * Callbacks used for verifying client attestation jwt, and calculating the thumbprint of the `cnf` key.
   * `verifyJws` decides whether the attester is trusted, for example by validating the `x5c` chain. A client
   * attestation signed with a `jwk` signer is rejected before, as its key comes from the attestation itself.
   *
   * A client attestation signed with a `did` signer is passed to `verifyJws`, which must then check that
   * `signer.didUrl` belongs to a client attester the authorization server trusts. Resolving the DID is not enough:
   * anyone can create a did:jwk or did:key, or host a did:web, so any client could attest itself.
   */
  callbacks: Pick<CallbackContext, 'verifyJws' | 'hash'>

  // TODO: expectedIssuer?
}

export type VerifiedClientAttestationJwt = Awaited<ReturnType<typeof verifyClientAttestationJwt>>
export async function verifyClientAttestationJwt(options: VerifyClientAttestationJwtOptions) {
  const decodedJwt = decodeJwt({
    jwt: options.clientAttestationJwt,
    headerSchema: zClientAttestationJwtHeader,
    payloadSchema: zClientAttestationJwtPayload,
  })
  const { header, payload } = decodedJwt

  // No `signer`: it is established from the header and `iss`, as `jwsSignerFromHeader` does.
  const { signer } = await verifyJwt({
    jwt: decodedJwt,
    now: options.now,
    verifyJwsCallback: options.callbacks.verifyJws,
    // The attester must be one the authorization server trusts, so its key cannot come from the attestation
    // itself: `verifyJws` accepts a key from a `jwk` header for DPoP and PoP JWTs, and with it any client could
    // attest itself. A DID signer is allowed, and `verifyJws` must check that the DID is a trusted attester.
    allowedSignerMethods: ['x5c', 'federation', 'custom', 'did'],
    errorMessage: 'client attestation jwt verification failed.',
    skewSeconds: options.allowedSkewInSeconds,
  })

  if (options.expectedClientId && options.expectedClientId !== payload.sub) {
    throw new Oauth2Error(
      `Client attestation 'sub' (client_id) value '${payload.sub}' does not match the expected client id.`
    )
  }

  const confirmationJwkThumbprint = await calculateJwkThumbprint({
    hashAlgorithm: 'sha-256',
    hashCallback: options.callbacks.hash,
    jwk: payload.cnf.jwk,
  })

  if (
    options.expectedConfirmationJwkThumbprint &&
    options.expectedConfirmationJwkThumbprint !== confirmationJwkThumbprint
  ) {
    throw new Oauth2Error(
      `Client attestation 'cnf' jwk thumbprint '${confirmationJwkThumbprint}' does not match the expected jwk thumbprint. Use the same client instance key for all requests.`
    )
  }

  return {
    header,
    payload,
    signer,

    /**
     * base64url encoding of the JWK SHA-256 Thumbprint (according to [RFC7638]) of the client instance key (the
     * `cnf` key of the client attestation). Bind authorization sessions and refresh tokens to it, and pass it as
     * `expectedConfirmationJwkThumbprint` in later requests.
     */
    confirmationJwkThumbprint,
  }
}

export interface CreateClientAttestationJwtOptions {
  /**
   * Creation time of the JWT. If not provided the current date will be used
   */
  issuedAt?: Date

  /**
   * Expiration time of the JWT.
   */
  expiresAt: Date

  /**
   * Issuer of the client attestation, usually the identifier of the client backend (attester).
   *
   * The `iss` claim was removed from the Client Attestation JWT in draft 08, so it is only
   * included in the payload when this option is provided. It is also useful for interoperability
   * with <= draft 07 verifiers and when the KID is a relative DID URL to the issuer.
   */
  issuer?: string

  /**
   * The client id of the client instance.
   */
  clientId: string

  /**
   * The confirmation payload for the client, attesting the `jwk`, `key_type` and `user_authentication`
   */
  confirmation: ClientAttestationJwtPayload['cnf']

  /**
   * Additional payload to include in the client attestation jwt payload. Will be applied after
   * any default claims that are included, so add claims with caution.
   */
  additionalPayload?: Record<string, unknown>

  /**
   * Callback used for client attestation
   */
  callbacks: Pick<CallbackContext, 'signJws'>

  /**
   * The signer of the client attestation jwt.
   */
  signer: JwsSigner
}

export async function createClientAttestationJwt(options: CreateClientAttestationJwtOptions) {
  const header = parseWithErrorHandling(zClientAttestationJwtHeader, {
    typ: 'oauth-client-attestation+jwt',
    ...jwsHeaderFromSigner(options.signer),
  } satisfies ClientAttestationJwtHeader)

  const payload = parseWithErrorHandling(zClientAttestationJwtPayload, {
    // `iss` was removed from the Client Attestation JWT in draft 08. Only include it when a
    // legacy `issuer` is explicitly provided.
    ...(options.issuer ? { iss: options.issuer } : {}),
    iat: dateToSeconds(options.issuedAt ?? new Date()),
    exp: dateToSeconds(options.expiresAt),
    sub: options.clientId,
    cnf: options.confirmation,
    ...options.additionalPayload,
  } satisfies ClientAttestationJwtPayload)

  const { jwt } = await signJwt({ header, payload, signer: options.signer, signJwsCallback: options.callbacks.signJws })

  return jwt
}

export function extractClientAttestationJwtsFromHeaders(
  headers: FetchHeaders
):
  | { valid: false }
  | { valid: true; clientAttestationHeader?: undefined; clientAttestationPopHeader?: undefined }
  | { valid: true; clientAttestationHeader: string; clientAttestationPopHeader?: string } {
  const clientAttestationHeader = headers.get(oauthClientAttestationHeader)
  const clientAttestationPopHeader = headers.get(oauthClientAttestationPopHeader)

  if (!clientAttestationHeader && !clientAttestationPopHeader) {
    return { valid: true }
  }

  // A Client Attestation PoP header without a Client Attestation header is always invalid.
  if (!clientAttestationHeader) {
    return { valid: false }
  }

  if (!zCompactJwt.safeParse(clientAttestationHeader).success) {
    return { valid: false } as const
  }

  // draft 09 `attest_jwt_client_auth_dpop`: the attestation header is present without a separate PoP
  // header (the DPoP proof serves as the PoP). This is only accepted later if a matching DPoP proof
  // is present.
  if (!clientAttestationPopHeader) {
    return { valid: true, clientAttestationHeader } as const
  }

  if (!zCompactJwt.safeParse(clientAttestationPopHeader).success) {
    return { valid: false } as const
  }

  return {
    valid: true,
    clientAttestationPopHeader,
    clientAttestationHeader,
  } as const
}

export interface VerifyClientAttestationOptions {
  authorizationServer: string
  clientAttestationJwt: string
  clientAttestationPopJwt: string
  callbacks: Pick<CallbackContext, 'verifyJws' | 'hash'>

  /**
   * The expected client id (the `sub` of the client attestation), for example the `client_id` of the request, or
   * the client id bound to an authorization session.
   */
  expectedClientId?: string

  /**
   * The expected JWK thumbprint of the client instance key (the `cnf` key of the client attestation), for example
   * the thumbprint bound to an authorization session or refresh token.
   */
  expectedConfirmationJwkThumbprint?: string

  /**
   * The challenge the authorization server issued, which the `challenge` of the client attestation PoP must
   * equal (draft 09 §6). If not provided the challenge won't be validated.
   *
   * A PoP with another challenge, or without one, is rejected with a `use_attestation_challenge` error. Its `headers`
   * have this challenge as `OAuth-Client-Attestation-Challenge`, so pass the challenge the client must use now, also
   * when the client did not send one.
   */
  expectedChallenge?: string

  /**
   * Date to use for expiration. If not provided current date will be used.
   */
  now?: Date

  /**
   * Allowed skew time in seconds for validity of token. Used for `exp`, `nbf` and `iat`
   * verification.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

export async function verifyClientAttestation({
  authorizationServer,
  clientAttestationJwt,
  clientAttestationPopJwt,
  callbacks,
  expectedClientId,
  expectedConfirmationJwkThumbprint,
  expectedChallenge,
  now,
  allowedSkewInSeconds,
}: VerifyClientAttestationOptions) {
  try {
    const clientAttestation = await verifyClientAttestationJwt({
      callbacks,
      clientAttestationJwt,
      expectedClientId,
      expectedConfirmationJwkThumbprint,
      now,
      allowedSkewInSeconds,
    })

    const clientAttestationPop = await verifyClientAttestationPopJwt({
      callbacks: callbacks,
      authorizationServer,
      clientAttestation,
      clientAttestationPopJwt,
      expectedChallenge,
      now,
      allowedSkewInSeconds,
    })

    return {
      clientAttestation,
      clientAttestationPop,
    }
  } catch (error) {
    // The `use_attestation_challenge` error of the PoP
    if (error instanceof Oauth2ServerErrorResponseError) throw error

    // Covers Oauth2Error, the jose errors and a ValidationError for a malformed client attestation. A wrong
    // option, such as a negative skew, is a mistake of the server, not of the client.
    if (error instanceof IdentityError && !(error instanceof JoseError && error.findIssue('invalid_argument'))) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidClient,
          error_description: `Error verifying client attestation. ${error.message}`,
        },
        {
          status: 401,
          cause: error,
        }
      )
    }

    throw new Oauth2ServerErrorResponseError(
      {
        error: Oauth2ErrorCodes.ServerError,
        error_description: 'Error during verification of client attestation jwt',
      },
      {
        status: 500,
        cause: error,
        internalMessage: 'Unknown error thrown during verification of client attestation jwt',
      }
    )
  }
}
