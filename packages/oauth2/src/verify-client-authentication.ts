import type { FetchHeaders } from '@openid4vc/utils'
import {
  base64,
  bytesToString,
  IdentityError,
  type OrPromise,
  parseWithSchema,
  zNonEmptyString,
} from '@owf/identity-common'
import { JoseError, type Jwk } from '@owf/jose'
import z from 'zod'
import type { CallbackContext } from './callbacks'
import {
  extractClientAttestationJwtsFromHeaders,
  type VerifiedClientAttestationJwt,
  verifyClientAttestation,
  verifyClientAttestationJwt,
} from './client-attestation/client-attestation'
import type { VerifiedClientAttestationPopJwt } from './client-attestation/client-attestation-pop'
import { oauthClientAttestationPopHeader } from './client-attestation/z-client-attestation'
import { SupportedClientAuthenticationMethod } from './client-authentication'
import { Oauth2ErrorCodes } from './common/z-oauth2-error'
import { Oauth2ServerErrorResponseError } from './error/Oauth2ServerErrorResponseError'
import type { AuthorizationServerMetadata } from './metadata/authorization-server/z-authorization-server-metadata'

export interface ParsedClientAuthenticationClientSecret {
  method: SupportedClientAuthenticationMethod.ClientSecretBasic | SupportedClientAuthenticationMethod.ClientSecretPost
  clientId: string
  clientSecret: string
}

export interface ParsedClientAuthenticationClientAttestationJwt {
  method: SupportedClientAuthenticationMethod.ClientAttestationJwt

  /**
   * The `client_id` parameter of the request, if it has one.
   */
  clientId?: string
  clientAttestationJwt: string
  clientAttestationPopJwt: string
}

/**
 * The request has a client attestation without a PoP, so the DPoP proof has to be the proof of possession.
 */
export interface ParsedClientAuthenticationClientAttestationJwtDpop {
  method: SupportedClientAuthenticationMethod.ClientAttestationJwtDpop

  /**
   * The `client_id` parameter of the request, if it has one.
   */
  clientId?: string
  clientAttestationJwt: string
}

/**
 * The request has a `client_id`, but the client does not authenticate.
 */
export interface ParsedClientAuthenticationNone {
  method: SupportedClientAuthenticationMethod.None
  clientId: string
}

/**
 * The request does not identify a client.
 */
export interface ParsedClientAuthenticationAnonymous {
  method: 'anonymous'
  clientId?: undefined
}

/**
 * The client authentication of a request. It has not been verified yet.
 *
 * Other methods, such as `private_key_jwt`, are not recognized: such a request has the method `none` or `anonymous`.
 */
export type ParsedClientAuthentication =
  | ParsedClientAuthenticationClientSecret
  | ParsedClientAuthenticationClientAttestationJwt
  | ParsedClientAuthenticationClientAttestationJwtDpop
  | ParsedClientAuthenticationNone
  | ParsedClientAuthenticationAnonymous

export interface ParseClientAuthenticationOptions {
  headers: FetchHeaders

  /**
   * The parameters of the request body
   */
  body: { client_id?: unknown; client_secret?: unknown }
}

const zClientAuthenticationBody = z.object({
  client_id: z.optional(zNonEmptyString),
  // RFC 6749 Section 2.3.1: the client secret can be an empty string
  client_secret: z.optional(z.string()),
})

// RFC 6749 Section 5.2: required in the response to a client that used the `Authorization` header. RFC 7617 Section 2
// requires a realm.
const basicChallengeHeaders = { 'WWW-Authenticate': 'Basic realm="oauth2"' }

/**
 * Get the client authentication from the headers and the body of a request, without verifying it.
 *
 * @throws {Oauth2ServerErrorResponseError} if it is malformed, or if the request uses more than one method
 */
export function parseClientAuthentication(options: ParseClientAuthenticationOptions): ParsedClientAuthentication {
  const parsedBody = parseWithSchema(zClientAuthenticationBody, options.body)
  if (!parsedBody.success) {
    throw Oauth2ServerErrorResponseError.fromValidationIssues(
      {
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `Invalid 'client_id' or 'client_secret' in request`,
      },
      parsedBody.issues
    )
  }
  const { client_id: clientId, client_secret: clientSecret } = parsedBody.data

  const clientAttestation = extractClientAttestationJwtsFromHeaders(options.headers)
  if (!clientAttestation.valid) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description:
        'Request contains client attestation header, but the values are not valid client attestation and client attestation PoP header.',
    })
  }
  const { clientAttestationHeader, clientAttestationPopHeader } = clientAttestation

  const basicCredentials = parseBasicCredentials(options.headers.get('Authorization'))

  // RFC 6749 Section 2.3: the client MUST NOT use more than one authentication method in each request
  if ([clientAttestationHeader, basicCredentials, clientSecret].filter((value) => value !== undefined).length > 1) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: 'Request contains more than one client authentication method',
    })
  }

  if (clientAttestationHeader !== undefined) {
    return clientAttestationPopHeader
      ? {
          method: SupportedClientAuthenticationMethod.ClientAttestationJwt,
          clientId,
          clientAttestationJwt: clientAttestationHeader,
          clientAttestationPopJwt: clientAttestationPopHeader,
        }
      : {
          method: SupportedClientAuthenticationMethod.ClientAttestationJwtDpop,
          clientId,
          clientAttestationJwt: clientAttestationHeader,
        }
  }

  if (basicCredentials) {
    if (clientId !== undefined && clientId !== basicCredentials.clientId) {
      throw new Oauth2ServerErrorResponseError(
        {
          error: Oauth2ErrorCodes.InvalidClient,
          error_description: `The 'client_id' does not match the client of the 'Authorization' header`,
        },
        { status: 401, headers: basicChallengeHeaders }
      )
    }

    return { method: SupportedClientAuthenticationMethod.ClientSecretBasic, ...basicCredentials }
  }

  if (clientSecret !== undefined) {
    if (clientId === undefined) {
      throw new Oauth2ServerErrorResponseError({
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `Missing required 'client_id' for the 'client_secret' in request`,
      })
    }

    return { method: SupportedClientAuthenticationMethod.ClientSecretPost, clientId, clientSecret }
  }

  return clientId !== undefined
    ? { method: SupportedClientAuthenticationMethod.None, clientId }
    : { method: 'anonymous' }
}

function parseBasicCredentials(authorization: string | null) {
  // The scheme is case-insensitive (RFC 9110 Section 11.1)
  if (authorization?.split(' ', 1)[0].toLowerCase() !== 'basic') return undefined

  // RFC 6749 Section 2.3.1: both are form-urlencoded, so the first `:` separates them
  const formUrlDecode = (value: string) => decodeURIComponent(value.replace(/\+/g, ' '))
  try {
    const credentials = bytesToString(base64.decode(authorization.slice('basic'.length).trim()), { fatal: true })
    const separator = credentials.indexOf(':')
    if (separator > 0) {
      return {
        clientId: formUrlDecode(credentials.slice(0, separator)),
        clientSecret: formUrlDecode(credentials.slice(separator + 1)),
      }
    }
  } catch {
    // The cause is left out, as it could contain the credentials
  }

  throw new Oauth2ServerErrorResponseError(
    {
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: `The 'Authorization' header does not contain valid Basic credentials`,
    },
    { status: 401, headers: basicChallengeHeaders }
  )
}

/**
 * How to verify the client authentication of a request.
 */
export interface ClientAuthenticationVerificationOptions {
  /**
   * The methods the client may use, where `anonymous` is a request that does not identify a client. A request with
   * another method is rejected.
   *
   * With `none` the `client_id` is only a claim of the client. If you allow it together with other methods, check that
   * the `method` of the result is the one the client is registered for, or a client could leave out its credentials.
   */
  allowedMethods: Array<SupportedClientAuthenticationMethod | 'anonymous'>

  /**
   * The expected client id, for example the client id bound to the authorization code or refresh token. An `anonymous`
   * request has no client id to match, so only allow it if that is acceptable.
   */
  expectedClientId?: string

  /**
   * Whether the client secret is the one of the client. Required if `client_secret_basic` or `client_secret_post` is
   * allowed. Return `false` for an unknown client. Compare the secrets in constant time, and protect the endpoint
   * against brute force attacks (RFC 6749 Section 2.3.1).
   */
  verifyClientSecret?: (options: { clientId: string; clientSecret: string }) => OrPromise<boolean>

  /**
   * Whether to ensure that the key used in client attestation confirmation is the same key used for DPoP. This only has
   * effect if both DPoP and a client attestation are present. It is always ensured for `attest_jwt_client_auth_dpop`.
   *
   * @default false
   */
  ensureConfirmationKeyMatchesDpopKey?: boolean

  /**
   * The challenge the authorization server issued, which the `challenge` of the client attestation PoP must equal
   * (Attestation-Based Client Authentication draft 12 Section 6). If not provided the challenge won't be validated.
   *
   * It is not used for `attest_jwt_client_auth_dpop`, where the `expectedNonce` of the DPoP proof takes its place
   * (draft 12 Section 5.2).
   */
  expectedChallenge?: string

  /**
   * The expected JWK thumbprint of the client instance key (the `cnf` key of the client attestation) that is bound to
   * the authorization session or refresh token. Refresh tokens issued to a client instance MUST be bound to its client
   * instance key (draft 12 Section 10.3), and other requests of a session can be bound to it as well. A client
   * attestation is required when this is set.
   */
  expectedConfirmationJwkThumbprint?: string

  /**
   * Allowed skew time in seconds for validity of the client attestation and client attestation pop jwts. Used for
   * `exp`, `nbf` and `iat` verification.
   *
   * @default 30
   */
  allowedSkewInSeconds?: number
}

/**
 * The parsed client authentication of a request, and how to verify it.
 */
export type VerifyRequestClientAuthentication = ParsedClientAuthentication & ClientAuthenticationVerificationOptions

export interface VerifyClientAuthenticationOptions {
  clientAuthentication: VerifyRequestClientAuthentication
  authorizationServerMetadata: AuthorizationServerMetadata

  /**
   * The verified DPoP key of the request. The `jwk` must only be set if the DPoP proof of this request was verified:
   * the proof is the proof of possession of `attest_jwt_client_auth_dpop`, and `dpop_jkt` can't replace it.
   */
  dpop?: { jwkThumbprint: string; jwk?: Jwk }

  /**
   * Date to use for expiration. If not provided current date will be used.
   */
  now?: Date

  callbacks: Pick<CallbackContext, 'hash' | 'verifyJws'>
}

/**
 * The verified client authentication of a request. With the methods `none` and `anonymous` the client is not
 * authenticated.
 */
export type VerifiedClientAuthentication =
  | {
      method:
        | SupportedClientAuthenticationMethod.ClientSecretBasic
        | SupportedClientAuthenticationMethod.ClientSecretPost
        | SupportedClientAuthenticationMethod.None
      clientId: string
      clientAttestation?: undefined
      clientAttestationPop?: undefined
    }
  | {
      method: SupportedClientAuthenticationMethod.ClientAttestationJwt
      clientId: string
      clientAttestation: VerifiedClientAttestationJwt
      clientAttestationPop: VerifiedClientAttestationPopJwt
    }
  | {
      method: SupportedClientAuthenticationMethod.ClientAttestationJwtDpop
      clientId: string
      clientAttestation: VerifiedClientAttestationJwt
      clientAttestationPop?: undefined
    }
  | { method: 'anonymous'; clientId?: undefined; clientAttestation?: undefined; clientAttestationPop?: undefined }

/**
 * Verify the client authentication of a request to the authorization server.
 *
 * The verification of the pushed authorization, authorization challenge, interactive authorization and access token
 * requests calls this for their `clientAuthentication` option.
 *
 * @throws {Oauth2ServerErrorResponseError} if the client authentication is not valid. Add its `headers` to the response.
 */
export async function verifyClientAuthentication(
  options: VerifyClientAuthenticationOptions
): Promise<VerifiedClientAuthentication> {
  const { clientAuthentication } = options
  const { method, expectedClientId, expectedConfirmationJwkThumbprint } = clientAuthentication
  const isBasic = method === SupportedClientAuthenticationMethod.ClientSecretBasic

  const invalidClient = (errorDescription: string) =>
    new Oauth2ServerErrorResponseError(
      { error: Oauth2ErrorCodes.InvalidClient, error_description: errorDescription },
      isBasic ? { status: 401, headers: basicChallengeHeaders } : undefined
    )

  if (!clientAuthentication.allowedMethods.includes(method)) {
    throw invalidClient(
      `The client authentication of the request is missing or not supported. Supported are: ${clientAuthentication.allowedMethods.join(', ')}`
    )
  }

  if (
    expectedClientId !== undefined &&
    clientAuthentication.clientId !== undefined &&
    clientAuthentication.clientId !== expectedClientId
  ) {
    throw invalidClient('The client id does not match the expected client id')
  }

  if (
    method === SupportedClientAuthenticationMethod.ClientAttestationJwt ||
    method === SupportedClientAuthenticationMethod.ClientAttestationJwtDpop
  ) {
    return verifyClientAttestationAuthentication(options, clientAuthentication)
  }

  if (expectedConfirmationJwkThumbprint !== undefined) {
    throw invalidClient('Missing required client attestation in request')
  }

  switch (method) {
    case SupportedClientAuthenticationMethod.ClientSecretBasic:
    case SupportedClientAuthenticationMethod.ClientSecretPost: {
      const { clientId, clientSecret, verifyClientSecret } = clientAuthentication
      if (!verifyClientSecret) {
        throw new Oauth2ServerErrorResponseError(
          { error: Oauth2ErrorCodes.ServerError, error_description: 'Error during verification of client secret' },
          { status: 500, internalMessage: `'verifyClientSecret' is required to allow the method '${method}'` }
        )
      }

      if ((await verifyClientSecret({ clientId, clientSecret })) !== true) {
        throw invalidClient('Invalid client credentials')
      }

      return { method, clientId }
    }
    case SupportedClientAuthenticationMethod.None:
      return { method, clientId: clientAuthentication.clientId }
    case 'anonymous':
      return { method }
  }
}

async function verifyClientAttestationAuthentication(
  { authorizationServerMetadata, callbacks, dpop, now }: VerifyClientAuthenticationOptions,
  clientAuthentication: ClientAuthenticationVerificationOptions &
    (ParsedClientAuthenticationClientAttestationJwt | ParsedClientAuthenticationClientAttestationJwtDpop)
): Promise<VerifiedClientAuthentication> {
  const attestationOptions = {
    callbacks,
    clientAttestationJwt: clientAuthentication.clientAttestationJwt,
    // draft 12 Section 7.5: a `client_id` in the request must be the `sub` of the client attestation
    expectedClientId: clientAuthentication.expectedClientId ?? clientAuthentication.clientId,
    expectedConfirmationJwkThumbprint: clientAuthentication.expectedConfirmationJwkThumbprint,
    now,
    allowedSkewInSeconds: clientAuthentication.allowedSkewInSeconds,
  }

  if (clientAuthentication.method === SupportedClientAuthenticationMethod.ClientAttestationJwt) {
    const verified = await verifyClientAttestation({
      ...attestationOptions,
      authorizationServer: authorizationServerMetadata.issuer,
      clientAttestationPopJwt: clientAuthentication.clientAttestationPopJwt,
      expectedChallenge: clientAuthentication.expectedChallenge,
    })

    if (clientAuthentication.ensureConfirmationKeyMatchesDpopKey && dpop) {
      assertConfirmationKeyMatchesDpopKey(verified.clientAttestation.confirmationJwkThumbprint, dpop.jwkThumbprint)
    }

    return { method: clientAuthentication.method, clientId: verified.clientAttestation.payload.sub, ...verified }
  }

  // draft 12 Section 5.2: the DPoP proof is the proof of possession, and `dpop_jkt` can't substitute for it
  if (!dpop?.jwk) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidClient,
      error_description: `Client attestation provided without an '${oauthClientAttestationPopHeader}' header, but no valid DPoP proof is present. The '${clientAuthentication.method}' method requires a DPoP proof.`,
    })
  }

  let clientAttestation: VerifiedClientAttestationJwt
  try {
    clientAttestation = await verifyClientAttestationJwt(attestationOptions)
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

  // draft 12 Section 7.3: always required for this method
  assertConfirmationKeyMatchesDpopKey(clientAttestation.confirmationJwkThumbprint, dpop.jwkThumbprint)

  return { method: clientAuthentication.method, clientId: clientAttestation.payload.sub, clientAttestation }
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
