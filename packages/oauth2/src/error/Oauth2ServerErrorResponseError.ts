import { type ValidationIssue, validationErrorMessage } from '@owf/identity-common'
import type { Oauth2ErrorResponse } from '../common/z-oauth2-error'
import type { Oauth2ErrorOptions } from '../error/Oauth2Error'
import { Oauth2Error } from './Oauth2Error'

type Oauth2ServerErrorResponseErrorOptions = Oauth2ErrorOptions & {
  internalMessage?: string

  /**
   * @default 400
   */
  status?: number

  /**
   * Headers the error response must have.
   */
  headers?: Record<string, string>
}

export class Oauth2ServerErrorResponseError extends Oauth2Error {
  public readonly status: number

  /**
   * Headers to add to the error response, such as `DPoP-Nonce` for a `use_dpop_nonce` error.
   */
  public readonly headers: Record<string, string>

  public constructor(
    public readonly errorResponse: Oauth2ErrorResponse,
    options?: Oauth2ServerErrorResponseErrorOptions
  ) {
    super(
      `${options?.internalMessage ?? errorResponse.error_description}\n${JSON.stringify(errorResponse, null, 2)}`,
      options
    )
    this.status = options?.status ?? 400
    this.headers = options?.headers ?? {}
  }

  /**
   * The error response for a request that does not validate. Only the given `error_description` is sent to the
   * client, as RFC 6749 Section 5.2 doesn't allow the line breaks and quotes of the issues. The issues are in the
   * message.
   */
  public static fromValidationIssues(
    errorResponse: Oauth2ErrorResponse & { error_description: string },
    issues: readonly ValidationIssue[]
  ): Oauth2ServerErrorResponseError {
    return new Oauth2ServerErrorResponseError(errorResponse, {
      internalMessage: validationErrorMessage(errorResponse.error_description, issues),
    })
  }
}
