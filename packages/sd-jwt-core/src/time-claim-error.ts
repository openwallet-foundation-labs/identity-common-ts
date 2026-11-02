import { dateToSeconds } from '@owf/identity-common'
import { JoseClaimVerificationError } from '@owf/jose'
import type { JwtTimeClaimErrorCode, JwtTimeClaimErrorDetails } from './types'
import { JwtTimeClaimError } from './utils'

/** The JWT a time check runs on. It selects the error codes of a failed check. */
export type JwtRole = 'jwt' | 'key-binding-jwt'

type TimeClaimFailure = 'notYetValid' | 'expired' | 'tooOld'

const TIME_CLAIM_ERROR_CODES: Record<JwtRole, Record<TimeClaimFailure, JwtTimeClaimErrorCode>> = {
  jwt: { notYetValid: 'JWT_NOT_YET_VALID', expired: 'JWT_EXPIRED', tooOld: 'JWT_TOO_OLD' },
  'key-binding-jwt': {
    notYetValid: 'KEY_BINDING_JWT_NOT_YET_VALID',
    expired: 'KEY_BINDING_JWT_EXPIRED',
    tooOld: 'KEY_BINDING_JWT_TOO_OLD',
  },
}

/** What the time claims of a JWT were verified against, as `verifyJwtClaims` of `@owf/jose` was called. */
export interface JwtTimeClaimContext {
  /**
   * The JWT the claims belong to.
   *
   * @default 'jwt'
   */
  role?: JwtRole

  /** The payload whose claims were verified. */
  payload: Record<string, unknown> | undefined

  /** The time the claims were verified at. */
  now: Date

  /** The clock skew that was allowed, in seconds. */
  skewSeconds: number

  /** The maximum age that was verified, in seconds. */
  maxAgeSeconds?: number
}

const timeClaimFailure = ({ claim, reason }: JoseClaimVerificationError): TimeClaimFailure | undefined => {
  if (reason === 'not-yet-valid' && (claim === 'iat' || claim === 'nbf')) return 'notYetValid'
  if (reason === 'expired' && claim === 'exp') return 'expired'
  // `@owf/jose` reports a token that is older than the maximum age as an expired `iat`
  if (reason === 'expired' && claim === 'iat') return 'tooOld'
  return undefined
}

/**
 * Returns a failed `iat`, `nbf`, `exp` or maximum age check that `@owf/jose` reported as a
 * {@link JwtTimeClaimError}, which carries the values the check compared and an error code for it.
 * Any other error is returned as it is.
 *
 * @param error - the error raised while the claims were verified.
 * @param context - what the claims were verified against.
 */
export function toJwtTimeClaimError(error: unknown, context: JwtTimeClaimContext): unknown {
  if (!(error instanceof JoseClaimVerificationError) || error instanceof JwtTimeClaimError) return error

  const failure = timeClaimFailure(error)
  const claim = error.claim as JwtTimeClaimErrorDetails['claim']
  const value = context.payload?.[claim]
  if (!failure || typeof value !== 'number') return error

  return new JwtTimeClaimError(error.message, {
    code: TIME_CLAIM_ERROR_CODES[context.role ?? 'jwt'][failure],
    details: {
      claim,
      value,
      currentDate: dateToSeconds(context.now),
      skewSeconds: context.skewSeconds,
      ...(failure === 'tooOld' && { maxAgeSeconds: context.maxAgeSeconds }),
    },
    cause: error,
  })
}
