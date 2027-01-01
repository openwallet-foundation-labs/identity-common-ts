import type { RequestLike } from '../common/z-common'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { extractDpopJwtFromHeaders } from '../dpop/dpop'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import { type ParsedClientAuthentication, parseClientAuthentication } from '../verify-client-authentication'

export interface ParseAuthorizationRequestOptions {
  request: RequestLike

  authorizationRequest: {
    dpop_jkt?: string
    client_id?: unknown

    /**
     * For a JAR this is the parameter next to the request object, as it is not a parameter of the authorization request.
     */
    client_secret?: unknown
  }
}

export interface ParseAuthorizationRequestResult {
  /**
   * The dpop params from the authorization request.
   *
   * Both `dpop_jkt` and DPoP header can be included in the request.
   *
   * The jkt and the signer of the jwt have not been verified against
   * each other yet, this only happens during verification
   */
  dpop?:
    | {
        jwkThumbprint: string
        jwt?: string
      }
    | {
        jwkThumbprint?: string
        jwt: string
      }

  /**
   * The client authentication of the authorization request. It has not been verified yet.
   */
  clientAuthentication: ParsedClientAuthentication
}

/**
 * Parse an authorization request.
 *
 * @throws {Oauth2ServerErrorResponseError}
 */
export function parseAuthorizationRequest(options: ParseAuthorizationRequestOptions): ParseAuthorizationRequestResult {
  // We only parse the dpop, we don't verify it yet
  const extractedDpopJwt = extractDpopJwtFromHeaders(options.request.headers)
  if (!extractedDpopJwt.valid) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidDpopProof,
      error_description: `Request contains a 'DPoP' header, but the value is not a valid DPoP jwt`,
    })
  }

  return {
    dpop: extractedDpopJwt.dpopJwt
      ? {
          jwt: extractedDpopJwt.dpopJwt,
          jwkThumbprint: options.authorizationRequest.dpop_jkt,
        }
      : // Basically the same as above, but with correct TS type hinting
        options.authorizationRequest.dpop_jkt
        ? {
            jwt: extractedDpopJwt.dpopJwt,
            jwkThumbprint: options.authorizationRequest.dpop_jkt,
          }
        : undefined,
    clientAuthentication: parseClientAuthentication({
      headers: options.request.headers,
      body: options.authorizationRequest,
    }),
  }
}
