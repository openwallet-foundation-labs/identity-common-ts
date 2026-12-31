import { type ValidationIssue, validationErrorMessage } from '@owf/identity-common'
import type z from 'zod'
import type { Oauth2ErrorResponse } from '../common/z-oauth2-error'
import type { Oauth2ErrorOptions } from '../error/Oauth2Error'
import { Oauth2Error } from './Oauth2Error'
import { toErrorResponseValidationIssues } from './validation-error-details'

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
    // The internal message already lists the validation issues, with more details
    const { owf_validation_issues: _, ...shownErrorResponse } = errorResponse
    super(
      `${options?.internalMessage ?? errorResponse.error_description}\n${JSON.stringify(shownErrorResponse, null, 2)}`,
      options
    )
    this.status = options?.status ?? 400
    this.headers = options?.headers ?? {}
  }

  /**
   * The error response for a request that does not validate. The `error_description` is sent as given, as RFC 6749
   * Section 5.2 doesn't allow the line breaks and quotes of the issues. The issues are in the message.
   *
   * The `code` and `path` of the issues are sent as `owf_validation_issues`, which has a prefix as it is not a
   * registered parameter (RFC 6749 Section 8.2). The path only has keys of the `schema` the request was parsed with,
   * and is left out without it, so the response never has a key or value of the request.
   */
  public static fromValidationIssues(
    errorResponse: Oauth2ErrorResponse & { error_description: string },
    issues: readonly ValidationIssue[],
    {
      schema,
      ...options
    }: Pick<Oauth2ServerErrorResponseErrorOptions, 'cause' | 'internalMessage'> & {
      schema?: z.core.$ZodType
    } = {}
  ): Oauth2ServerErrorResponseError {
    const validationIssues = toErrorResponseValidationIssues(issues, schema)
    return new Oauth2ServerErrorResponseError(
      { ...errorResponse, ...(validationIssues.length ? { owf_validation_issues: validationIssues } : {}) },
      { internalMessage: validationErrorMessage(errorResponse.error_description, issues), ...options }
    )
  }
}
