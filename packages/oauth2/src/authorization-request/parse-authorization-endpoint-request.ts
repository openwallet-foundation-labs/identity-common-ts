import { URL } from '@openid4vc/utils'
import { parseWithSchema, type ValidationIssue, validationErrorMessage } from '@owf/identity-common'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { Oauth2AuthorizationEndpointError } from '../error/Oauth2AuthorizationEndpointError'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import { decodeJarRequestObject } from '../jar/handle-jar-request/verify-jar-request'
import {
  type AuthorizationEndpointRequest,
  type PushedAuthorizationRequest,
  pushedAuthorizationRequestUriPrefix,
  zAuthorizationEndpointRequest,
  zPushedAuthorizationRequest,
} from './z-authorization-request'

export interface ParseAuthorizationEndpointRequestOptions {
  /**
   * The absolute url of the request to the authorization endpoint, including the query.
   */
  url: string
}

export type ParseAuthorizationEndpointRequestResult =
  | {
      /** The authorization request parameters are in the query (RFC 6749 Section 4.1.1). */
      type: 'parameters'
      authorizationRequest: AuthorizationEndpointRequest
    }
  | {
      /** The authorization request is the request object in the `request` parameter (RFC 9101 Section 5.1). */
      type: 'request_object'

      /**
       * The parameters of the request object. Parameters in the query are ignored (RFC 9101 Section 6.3).
       */
      authorizationRequest: AuthorizationEndpointRequest

      /**
       * The request object. Its signature is not verified yet, so it MUST be provided to the verification.
       */
      authorizationRequestJwt: string
    }
  | {
      /** The `request_uri` references a pushed authorization request (RFC 9126 Section 4). */
      type: 'pushed'

      /**
       * The `request_uri` to look up the stored authorization request with, and the `client_id`, which has to be
       * the client that pushed it.
       */
      pushedAuthorizationRequest: PushedAuthorizationRequest
    }

/**
 * Parse a request to the authorization endpoint. No `request_uri` is fetched.
 *
 * @throws {Oauth2AuthorizationEndpointError} if the error may be sent to the `redirect_uri`, once that is verified
 * @throws {Oauth2ServerErrorResponseError} if the error must not be sent to the `redirect_uri`
 */
export function parseAuthorizationEndpointRequest(
  options: ParseAuthorizationEndpointRequestOptions
): ParseAuthorizationEndpointRequestResult {
  const { parameters, hasRepeatedParameter } = decodeQueryParameters(options.url)
  const hasRequest = 'request' in parameters
  const hasRequestUri = 'request_uri' in parameters

  if (hasRepeatedParameter) {
    const errorResponse = {
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: 'A parameter must not be included more than once in the authorization request.',
    }
    // With a request object or request_uri, the redirect_uri of the query is not the one of the request
    throw hasRequest || hasRequestUri
      ? new Oauth2ServerErrorResponseError(errorResponse)
      : createParseError(errorResponse, parameters)
  }

  if (hasRequest && hasRequestUri) {
    // RFC 9101 Section 5
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: `The 'request' and 'request_uri' parameters must not both be present.`,
    })
  }

  if (hasRequestUri) return parsePushedReference(parameters)
  if (hasRequest) return parseRequestObject(parameters)

  const parsed = parseWithSchema(zAuthorizationEndpointRequest, parameters)
  if (!parsed.success) {
    throw createParseError(
      { error: Oauth2ErrorCodes.InvalidRequest, error_description: 'Invalid authorization request.' },
      parameters,
      parsed.issues
    )
  }

  return { type: 'parameters', authorizationRequest: parsed.data }
}

function decodeQueryParameters(url: string) {
  const values = new Map<string, string[]>()
  new URL(url).searchParams.forEach((value, name) => {
    values.set(name, [...(values.get(name) ?? []), value])
  })

  let hasRepeatedParameter = false
  const parameters: [string, string | string[]][] = []
  for (const [name, all] of values) {
    // RFC 6749 Section 3.1: a parameter must not be included more than once. RFC 8707 Section 2 allows it for resource
    if (all.length > 1 && name !== 'resource') {
      hasRepeatedParameter = true
      parameters.push([name, all])
      continue
    }

    // RFC 6749 Section 3.1: a parameter without a value is treated as omitted
    const present = all.filter((value) => value !== '')
    if (present.length > 0) parameters.push([name, present.length === 1 ? present[0] : present])
  }

  return { parameters: Object.fromEntries(parameters) as Record<string, unknown>, hasRepeatedParameter }
}

function parsePushedReference(parameters: Record<string, unknown>): ParseAuthorizationEndpointRequestResult {
  const parsed = parseWithSchema(zPushedAuthorizationRequest, parameters)
  if (!parsed.success) {
    throw Oauth2ServerErrorResponseError.fromValidationIssues(
      {
        error: Oauth2ErrorCodes.InvalidRequest,
        error_description: `Invalid authorization request with a 'request_uri'.`,
      },
      parsed.issues
    )
  }

  const { client_id, request_uri } = parsed.data
  if (!request_uri.startsWith(pushedAuthorizationRequestUriPrefix)) {
    // RFC 9101 Section 7
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.RequestUriNotSupported,
      error_description: `Only the 'request_uri' of a pushed authorization request is supported.`,
    })
  }

  return { type: 'pushed', pushedAuthorizationRequest: { client_id, request_uri } }
}

function parseRequestObject(parameters: Record<string, unknown>): ParseAuthorizationEndpointRequestResult {
  const authorizationRequestJwt = parameters.request as string
  const payload = decodeJarRequestObject(authorizationRequestJwt)

  // RFC 9101 Section 6.3. Only checked here, as the client_id of the query is not part of the result
  if (payload.client_id !== parameters.client_id) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: 'client_id does not match the request object client_id.',
    })
  }

  const parsed = parseWithSchema(zAuthorizationEndpointRequest, payload)
  if (!parsed.success) {
    throw createParseError(
      {
        error: Oauth2ErrorCodes.InvalidRequestObject,
        error_description: 'Invalid authorization request. Could not parse jar request payload.',
      },
      payload,
      parsed.issues
    )
  }

  return { type: 'request_object', authorizationRequest: parsed.data, authorizationRequestJwt }
}

const zUnverifiedRequest = zAuthorizationEndpointRequest.pick({ client_id: true, redirect_uri: true, state: true })

/**
 * RFC 6749 Section 4.1.2.1: an error is only sent to the client if its client_id and redirect_uri are valid
 */
function createParseError(
  errorResponse: { error: Oauth2ErrorCodes; error_description: string },
  parameters: Record<string, unknown>,
  issues: readonly ValidationIssue[] = []
) {
  const internalMessage = validationErrorMessage(errorResponse.error_description, issues)
  const unverified = parseWithSchema(zUnverifiedRequest, parameters)
  if (!unverified.success) return new Oauth2ServerErrorResponseError(errorResponse, { internalMessage })

  const { client_id, redirect_uri, state } = unverified.data
  return new Oauth2AuthorizationEndpointError(errorResponse, {
    internalMessage,
    unverifiedRequest: { client_id, redirect_uri, state },
  })
}
