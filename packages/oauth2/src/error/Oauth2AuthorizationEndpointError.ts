import type { Oauth2ErrorResponse } from '../common/z-oauth2-error'
import {
  Oauth2ServerErrorResponseError,
  type Oauth2ServerErrorResponseErrorOptions,
} from './Oauth2ServerErrorResponseError'

/**
 * An error of a request to the authorization endpoint that can be sent to the client with a redirect, if the
 * `redirect_uri` is valid.
 *
 * Any other error, including another `Oauth2ServerErrorResponseError`, must be shown to the user and must not be
 * sent to the `redirect_uri` of the request (RFC 6749 Section 4.1.2.1).
 */
export class Oauth2AuthorizationEndpointError extends Oauth2ServerErrorResponseError {
  /**
   * The redirect URI to send the `errorResponse` to, together with `state`. It is registered for the client. If it is
   * undefined, the error must not be redirected without checking `unverifiedRequest` first.
   */
  public readonly redirectUri?: string

  /**
   * The `state` to send with the `errorResponse` to `redirectUri`.
   */
  public readonly state?: string

  /**
   * The parameters of a request that could not be parsed. They are not verified: only redirect to the `redirect_uri`
   * if it is registered for the client with this `client_id`.
   */
  public readonly unverifiedRequest?: { client_id: string; redirect_uri?: string; state?: string }

  public constructor(
    errorResponse: Oauth2ErrorResponse,
    options: Oauth2ServerErrorResponseErrorOptions &
      Pick<Oauth2AuthorizationEndpointError, 'redirectUri' | 'state' | 'unverifiedRequest'>
  ) {
    super(errorResponse, options)
    this.redirectUri = options.redirectUri
    this.state = options.state
    this.unverifiedRequest = options.unverifiedRequest
  }
}
