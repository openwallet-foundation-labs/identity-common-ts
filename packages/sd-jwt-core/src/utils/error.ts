import { IdentityError } from '@owf/identity-common'
import { JoseValidationError, type JoseValidationIssue } from '@owf/jose'
import type {
  JwtTimeClaimErrorCode,
  JwtTimeClaimErrorDetails,
  VerificationErrorCode,
} from '../types/verification-error'

export interface SdJwtErrorOptions {
  /**
   * Additional information about the failure, for example the values a failed check compared.
   */
  details?: unknown

  /**
   * Machine-readable reason, set for failures that callers commonly need to tell apart (for example
   * an invalid status), so they do not have to parse the message. `safeVerify` reports it as the
   * error code.
   */
  code?: VerificationErrorCode

  /**
   * The error that caused this one.
   */
  cause?: unknown
}

/**
 * Base error class for `@sd-jwt/core`.
 *
 * Extends `IdentityError`, the base every error in these packages shares, which also provides
 * `details` and `getFullMessage()`.
 */
export class SdJwtError extends IdentityError {
  /**
   * Machine-readable reason, set for failures that callers commonly need to tell apart (for example
   * an invalid status), so they do not have to parse the message.
   */
  public readonly code?: VerificationErrorCode

  // NOTE: declared explicitly rather than passing `{ cause }` to `super`, as the project targets
  // ES2020 and `Error.cause` was only added in ES2022.
  public readonly cause?: unknown

  constructor(message: string, options: SdJwtErrorOptions = {}) {
    super(message, options.details)

    this.code = options.code
    this.cause = options.cause
  }
}

/**
 * Thrown when an `iat`, `nbf`, `exp` or maximum age check fails. `details` holds the values the
 * check compared: a token a few seconds past the allowed skew points to clock drift, one far past
 * it to an expired or stale token.
 *
 * It is the `JoseValidationError` that `@owf/jose` reports for the claims, with the same message and
 * issues, so it is caught like every other claim that does not verify. `code` tells the checks apart,
 * and the issuer-signed JWT from the Key Binding JWT.
 */
export class JwtTimeClaimError extends JoseValidationError {
  declare details: JwtTimeClaimErrorDetails

  /** Which check failed, and on which JWT. */
  public readonly code: JwtTimeClaimErrorCode

  public readonly cause?: unknown

  constructor(
    message: string,
    options: {
      issues: JoseValidationIssue[]
      details: JwtTimeClaimErrorDetails
      code: JwtTimeClaimErrorCode
      cause?: unknown
    }
  ) {
    super(message, options.issues)
    // The message of the error it replaces already lists the issues
    this.message = message
    this.details = options.details
    this.code = options.code
    this.cause = options.cause
  }
}

/**
 * Narrows an unknown caught value to an Error instance.
 */
export function ensureError(value: unknown): Error {
  if (value instanceof Error) return value
  if (typeof value === 'string') return new Error(value)
  return new Error(String(value))
}
