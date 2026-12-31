import { zHttpsUrl } from '@openid4vc/utils'
import { zNonEmptyString } from '@owf/identity-common'
import { z } from 'zod'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'

export const zJarAuthorizationRequest = z
  .object({
    request: z.optional(zNonEmptyString),
    request_uri: z.optional(zHttpsUrl),
    client_id: z.optional(zNonEmptyString),
  })
  .loose()
  // Without this, any object matches and a non-JAR request that fails its own schema passes as JAR in a union
  .refine(({ request, request_uri }) => request !== undefined || request_uri !== undefined, {
    message: 'request or request_uri must be present',
    params: { code: 'missing_value', context: { expected: 'request or request_uri' } },
    // Otherwise zod reports only this issue for a union, and not what is missing in a non-JAR request
    abort: true,
  })
export type JarAuthorizationRequest = z.infer<typeof zJarAuthorizationRequest>

export function validateJarRequestParams(options: {
  jarRequestParams: JarAuthorizationRequest
  allowRequestUri?: boolean
}) {
  const { jarRequestParams, allowRequestUri = false } = options

  if (jarRequestParams.request && jarRequestParams.request_uri) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequestObject,
      error_description: 'request and request_uri cannot both be present in a JAR request',
    })
  }

  if (!jarRequestParams.request && !jarRequestParams.request_uri) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequestObject,
      error_description: 'request or request_uri must be present',
    })
  }

  if (jarRequestParams.request_uri && !allowRequestUri) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequestObject,
      error_description: 'request_uri is not allowed',
    })
  }

  return jarRequestParams as JarAuthorizationRequest &
    ({ request_uri: string; request?: never } | { request: string; request_uri?: never })
}

export function isJarAuthorizationRequest(request: JarAuthorizationRequest): request is JarAuthorizationRequest {
  return 'request' in request || 'request_uri' in request
}

/**
 * Whether the (unparsed) request contains a `request_uri` parameter. Use this to reject requests
 * passed by reference before parsing, as parsing a JAR request with `request_uri` will fetch it.
 */
export function hasRequestUri(request: unknown): request is { request_uri: unknown } {
  return typeof request === 'object' && request !== null && 'request_uri' in request
}
