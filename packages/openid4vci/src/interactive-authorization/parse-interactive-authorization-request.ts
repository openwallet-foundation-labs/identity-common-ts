import {
  type CallbackContext,
  hasRequestUri,
  isJarAuthorizationRequest,
  Oauth2ErrorCodes,
  Oauth2ServerErrorResponseError,
  type ParseAuthorizationRequestResult,
  parseAuthorizationRequest,
  parseJarRequest,
  type RequestLike,
  zJarAuthorizationRequest,
} from '@openid4vc/oauth2'
import { parseWithErrorHandling, parseWithSchema } from '@owf/identity-common'
import { decodeJwt } from '@owf/jose'
import z from 'zod'
import type {
  InteractiveAuthorizationFollowUpRequest,
  InteractiveAuthorizationInitialRequest,
} from './z-interactive-authorization.js'
import {
  isInteractiveAuthorizationFollowUpRequest,
  zInteractiveAuthorizationFollowUpRequest,
  zInteractiveAuthorizationInitialRequest,
} from './z-interactive-authorization.js'

export enum InteractiveAuthorizationRequestType {
  Initial = 'Initial',
  FollowUp = 'FollowUp',
}

export interface ParseInteractiveAuthorizationRequestOptions {
  /**
   * The HTTP request object
   */
  request: RequestLike

  /**
   * The parsed request body (already decoded from form URL encoded)
   */
  interactiveAuthorizationRequest: unknown

  /**
   * Callbacks. JAR request objects passed by reference (`request_uri`) are not supported.
   */
  callbacks: Pick<CallbackContext, 'fetch' | 'fetchLimits'>
}

export interface ParseInteractiveAuthorizationInitialRequestResult extends ParseAuthorizationRequestResult {
  type: 'Initial'

  /**
   * The parsed interactive authorization request
   * Can be either an initial request or a follow-up request
   */
  interactiveAuthorizationRequest: InteractiveAuthorizationInitialRequest

  /**
   * The JWT-secured request object, if the request was sent as a JAR.
   * May be undefined if the request object is not a JAR.
   */
  interactiveAuthorizationRequestJwt?: string

  /**
   * List of interaction types supported by the wallet.
   */
  interactionTypesSupported: string[]
}

export interface ParseInteractiveAuthorizationFollowUpRequestResult
  extends Pick<ParseAuthorizationRequestResult, 'clientAuthentication'> {
  type: 'FollowUp'

  /**
   * The parsed interactive authorization request
   */
  interactiveAuthorizationRequest: InteractiveAuthorizationFollowUpRequest

  /**
   * The DPoP proof from the request headers. It has not been verified yet.
   */
  dpop?: { jwt: string }
}

/**
 * Parse an Interactive Authorization Request
 *
 * This function parses and validates an Interactive Authorization Endpoint request.
 * It automatically detects whether this is an initial request, a follow-up request,
 * or a JAR (JWT-secured) request based on the parameters present.
 *
 * @param options - Parsing options
 * @returns The parsed request and metadata
 * @throws {Oauth2ServerErrorResponseError} if validation fails
 *
 * @example Parse initial request
 * ```ts
 * const { interactiveAuthorizationRequest, isFollowUpRequest } = await parseInteractiveAuthorizationRequest({
 *   request: req,
 *   interactiveAuthorizationRequest: req.body,
 *   callbacks: { fetch }
 * })
 * // isFollowUpRequest = false
 * ```
 *
 * @example Parse follow-up request
 * ```ts
 * const { interactiveAuthorizationRequest, isFollowUpRequest } = await parseInteractiveAuthorizationRequest({
 *   request: req,
 *   interactiveAuthorizationRequest: req.body,
 *   callbacks: { fetch }
 * })
 * // isFollowUpRequest = true
 * ```
 *
 * @example Parse JAR request
 * ```ts
 * const { interactiveAuthorizationRequest, interactiveAuthorizationRequestJwt } = await parseInteractiveAuthorizationRequest({
 *   request: req,
 *   interactiveAuthorizationRequest: req.body,
 *   callbacks: { fetch }
 * })
 * // interactiveAuthorizationRequestJwt contains the signed JWT
 * ```
 */
export async function parseInteractiveAuthorizationRequest(
  options: ParseInteractiveAuthorizationRequestOptions
): Promise<ParseInteractiveAuthorizationFollowUpRequestResult | ParseInteractiveAuthorizationInitialRequestResult> {
  // The request_uri parameter must not be provided, as the request is pushed directly to the authorization server.
  // We check this before parsing the JAR, as otherwise the request_uri would be fetched.
  if (hasRequestUri(options.interactiveAuthorizationRequest)) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `The 'request_uri' parameter must not be provided in an interactive authorization request.`,
    })
  }

  const parsed = parseWithErrorHandling(
    z.union([
      zInteractiveAuthorizationInitialRequest,
      zInteractiveAuthorizationFollowUpRequest,
      zJarAuthorizationRequest,
    ]),
    options.interactiveAuthorizationRequest,
    'Invalid interactive authorization request. Could not parse as initial request, follow-up request, or JAR request.'
  )

  // Check if it's a follow-up request first
  if (isInteractiveAuthorizationFollowUpRequest(parsed)) {
    // Follow-up requests have minimal parameters, so we only parse the client authentication and the DPoP proof
    const { clientAuthentication, dpop } = parseAuthorizationRequest({
      authorizationRequest: { client_id: parsed.client_id, client_secret: parsed.client_secret },
      request: options.request,
    })

    return {
      type: InteractiveAuthorizationRequestType.FollowUp,
      interactiveAuthorizationRequest: parsed,
      dpop: dpop?.jwt ? { jwt: dpop.jwt } : undefined,
      clientAuthentication,
    }
  }

  // Check if it's a JAR request
  let interactiveAuthorizationRequest: InteractiveAuthorizationInitialRequest
  let interactiveAuthorizationRequestJwt: string | undefined
  if (isJarAuthorizationRequest(parsed)) {
    // Parse the JAR request to get the JWT
    const parsedJar = await parseJarRequest({
      jarRequestParams: parsed,
      callbacks: options.callbacks,
      allowRequestUri: false,
    })
    const jwt = decodeJwt({ jwt: parsedJar.authorizationRequestJwt })

    const parsedInteractiveAuthorizationRequest = parseWithSchema(zInteractiveAuthorizationInitialRequest, jwt.payload)
    if (!parsedInteractiveAuthorizationRequest.success) {
      throw Oauth2ServerErrorResponseError.fromValidationIssues(
        {
          error: Oauth2ErrorCodes.InvalidRequest,
          error_description: 'Invalid interactive authorization request. Could not parse JAR request payload.',
        },
        parsedInteractiveAuthorizationRequest.issues
      )
    }

    interactiveAuthorizationRequestJwt = parsedJar.authorizationRequestJwt
    interactiveAuthorizationRequest = parsedInteractiveAuthorizationRequest.data
  } else {
    // Regular (non-JAR) request - already validated by the union parse above
    interactiveAuthorizationRequest = parsed
  }

  const { clientAuthentication, dpop } = parseAuthorizationRequest({
    authorizationRequest: { ...interactiveAuthorizationRequest, client_secret: parsed.client_secret },
    request: options.request,
  })

  return {
    type: InteractiveAuthorizationRequestType.Initial,
    interactiveAuthorizationRequest,
    interactiveAuthorizationRequestJwt,
    dpop,
    clientAuthentication,

    interactionTypesSupported: interactiveAuthorizationRequest.interaction_types_supported.split(','),
  }
}
