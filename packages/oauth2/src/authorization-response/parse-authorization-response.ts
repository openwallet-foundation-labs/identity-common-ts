import { URL } from '@openid4vc/utils'
import { parseWithSchema, unionParams, validationErrorMessage } from '@owf/identity-common'
import z from 'zod'
import { Oauth2ErrorCodes } from '../common/z-oauth2-error'
import { Oauth2ServerErrorResponseError } from '../error/Oauth2ServerErrorResponseError'
import {
  type AuthorizationErrorResponse,
  type AuthorizationResponse,
  type AuthorizationSessionResponse,
  zAuthorizationErrorResponse,
  zAuthorizationResponse,
  zAuthorizationSessionResponse,
} from './z-authorization-response'

export interface ParseAuthorizationResponseOptions {
  url: string
}

/**
 * Parse an authorization response redirect URL.
 *
 * The response has an `error`, a `code`, or neither. In the last case it has an `auth_session`, with which an
 * interactive authorization continues.
 *
 * @throws {Oauth2ServerErrorResponseError}
 */
export function parseAuthorizationResponseRedirectUrl(
  options: ParseAuthorizationResponseOptions
): AuthorizationResponse | AuthorizationErrorResponse | AuthorizationSessionResponse {
  const searchParams = Object.fromEntries(new URL(options.url).searchParams)

  const parsedAuthorizationResponse = parseWithSchema(
    z.union(
      [zAuthorizationErrorResponse, zAuthorizationResponse, zAuthorizationSessionResponse],
      unionParams('Invalid authorization response', [
        'error response',
        'authorization code response',
        'auth session response',
      ])
    ),
    searchParams
  )

  if (!parsedAuthorizationResponse.success) {
    throw new Oauth2ServerErrorResponseError({
      error: Oauth2ErrorCodes.InvalidRequest,
      error_description: validationErrorMessage(
        'Error occurred during validation of authorization response redirect URL.',
        parsedAuthorizationResponse.issues
      ),
    })
  }

  return parsedAuthorizationResponse.data
}
