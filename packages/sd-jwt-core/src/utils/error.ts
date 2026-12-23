import {
  type CommonValidationCode,
  IdentityError,
  type IdentityErrorOptions,
  type SchemaValidationCode,
  type ValidationIssueOf,
} from '@owf/identity-common'
import { JoseError } from '@owf/jose'
import type { VerificationErrorCode } from '../types/verification-error'

/** Codes for the checks of an SD-JWT that no shared code fits */
export const SD_JWT_VALIDATION_CODES = {
  /**
   * A digest is in the payload or its disclosures more than once, or two disclosures have the same digest
   * (RFC 9901 Section 7.1, step 4)
   */
  DUPLICATE_DIGEST: 'duplicate_digest',
  /** No digest in the payload or the other disclosures references the disclosure (RFC 9901 Section 7.1, step 5) */
  UNREFERENCED_DISCLOSURE: 'unreferenced_disclosure',
  /** The type metadata fetched from a URI does not match its `vct#integrity` or `extends#integrity` */
  INTEGRITY_MISMATCH: 'integrity_mismatch',
} as const

/** A code of {@link SD_JWT_VALIDATION_CODES} */
export type SdJwtValidationCode = (typeof SD_JWT_VALIDATION_CODES)[keyof typeof SD_JWT_VALIDATION_CODES]

/** The context of the issues with a code of {@link SD_JWT_VALIDATION_CODES} */
export interface SdJwtValidationContexts {
  duplicate_digest: { digest: string }
  unreferenced_disclosure: { digest: string }
  integrity_mismatch: { uri: string; integrity: string }
}

/**
 * An issue of an SD-JWT, its disclosures, its Key Binding JWT or the type metadata of an SD-JWT VC. The JWTs
 * and the claims have the schema and common codes, e.g. `expired` for an `exp` in the past. The issues of
 * a disclosure are below `['disclosures', index]`, of the Key Binding JWT below `kbJwt` and of the type
 * metadata below `typeMetadata`.
 */
export type SdJwtValidationIssue = ValidationIssueOf<
  SdJwtValidationCode | CommonValidationCode | SchemaValidationCode,
  SdJwtValidationContexts
>

export type SdJwtErrorOptions = IdentityErrorOptions<SdJwtValidationIssue> & {
  /**
   * The code `safeVerify` reports for the error, instead of the one derived from its issues. For an error
   * a callback throws, e.g. `STATUS_INVALID` from `status.checkStatusValue`.
   */
  verificationErrorCode?: VerificationErrorCode
}

/**
 * The error of `@sd-jwt/core` and `@sd-jwt/sd-jwt-vc`, with an issue for each failure. An error of
 * `@owf/jose` is reported as an `SdJwtError` with its issues, and the `JoseError` as `cause`.
 */
export class SdJwtError extends IdentityError<SdJwtValidationIssue> {
  /**
   * The code `safeVerify` reports for the error: the `verificationErrorCode` it was created with, else
   * the code of its first error issue, or of its first failed time check.
   */
  public readonly code: VerificationErrorCode

  /** The code the error was created with, e.g. by a callback, see {@link SdJwtErrorOptions}. */
  public readonly verificationErrorCode?: VerificationErrorCode

  constructor(message: string, { verificationErrorCode, ...options }: SdJwtErrorOptions = {}) {
    super(message, options as IdentityErrorOptions<SdJwtValidationIssue>)

    this.verificationErrorCode = verificationErrorCode
    this.code = verificationErrorCode ?? verificationErrorCodeOf(this)
  }
}

/** The codes of a claim the verifier expects a value for, when it does not have it */
const EXPECTED_CLAIM_ERROR_CODES: Partial<Record<string | number, VerificationErrorCode>> = {
  iss: 'INVALID_ISSUER',
  sub: 'INVALID_SUBJECT',
  aud: 'INVALID_AUDIENCE',
  vct: 'INVALID_VCT',
}

type TimeCheck = 'notYetValid' | 'expired' | 'tooOld'

const TIME_CHECK_ERROR_CODES: Record<'jwt' | 'kbJwt', Record<TimeCheck, VerificationErrorCode>> = {
  jwt: { notYetValid: 'JWT_NOT_YET_VALID', expired: 'JWT_EXPIRED', tooOld: 'JWT_TOO_OLD' },
  kbJwt: {
    notYetValid: 'KEY_BINDING_JWT_NOT_YET_VALID',
    expired: 'KEY_BINDING_JWT_EXPIRED',
    tooOld: 'KEY_BINDING_JWT_TOO_OLD',
  },
}

/** The issue with its path within the JWT it is about, and whether that is the Key Binding JWT */
const withinJwt = ({ code, path, context }: SdJwtValidationIssue) => {
  const keyBinding = path[0] === 'kbJwt'
  return { code, context, keyBinding, path: keyBinding ? path.slice(1) : path }
}

/** The failed time check of an issue of `@owf/jose`, which reports a token older than the maximum age as an expired `iat` */
const timeCheckOf = ({ code, path: [claim] }: ReturnType<typeof withinJwt>): TimeCheck | undefined => {
  if (code === 'not_yet_valid' && (claim === 'iat' || claim === 'nbf')) return 'notYetValid'
  if (code === 'expired' && claim === 'exp') return 'expired'
  if (code === 'expired' && claim === 'iat') return 'tooOld'
  return undefined
}

const JWS_PARTS: ReadonlyArray<string | number> = ['protected', 'payload', 'signature']

/** Whether the issue is a JWT that is not well-formed, at the token or one of its parts, or uses a feature `@owf/jose` does not support */
const isMalformedJwt = ({ code, path }: ReturnType<typeof withinJwt>) =>
  code === 'unsupported' ||
  (code === 'invalid_format' && (path.length === 0 || (path.length === 1 && JWS_PARTS.includes(path[0]))))

/**
 * Whether the issue says the signature, the algorithm or the signer of a JWT does not verify: an `alg`
 * that is not allowed or a key that does not fit it, a signer that can't be established from the header,
 * a `crit` that is not valid or understood (RFC 7515 Section 4.1.11), or a verification callback that
 * reports a signature as verified without the key.
 */
const isSignatureIssue = ({ code, path, context }: ReturnType<typeof withinJwt>) =>
  code === 'invalid_signature' ||
  code === 'key_not_found' ||
  code === 'invalid_crit' ||
  code === 'unsupported_crit' ||
  (code === 'invalid_value' && (path[0] === 'alg' || path[0] === 'jwk')) ||
  (code === 'claim_value_mismatch' && path[0] === 'kid') ||
  (code === 'invalid_argument' && (context as { argument?: string } | undefined)?.argument === 'verifyJwsCallback')

/** The codes of a missing option or callback */
const ARGUMENT_ERROR_CODES: Partial<Record<string, VerificationErrorCode>> = {
  hasher: 'HASHER_NOT_FOUND',
  verifyJws: 'VERIFIER_NOT_FOUND',
  verifyKbJws: 'KEY_BINDING_VERIFIER_NOT_FOUND',
  verifyStatusJws: 'STATUS_VERIFICATION_FAILED',
}

/**
 * The code `safeVerify` reports for an error without a `verificationErrorCode`, from its first failed time
 * check or else its first error issue, by the code and path of the issue.
 *
 * A verification callback that throws is reported by `@owf/jose` as a signature that does not verify, with
 * what it threw as `cause`. Only the `verificationErrorCode` of an `SdJwtError` it threw is kept, else it
 * is an `UNKNOWN_ERROR`: the issues of that error are about what the callback verified, such as a trust
 * chain, not about this JWT.
 *
 * An issue with no more specific code is an `INVALID_JWT_FORMAT` when `@owf/jose` reported it, as the JWT is
 * not the JWT it has to be, and an `INVALID_SD_JWT` when the SD-JWT around it is not valid.
 */
function verificationErrorCodeOf(error: SdJwtError): VerificationErrorCode {
  const errors = error.issues.filter((issue) => issue.severity === 'error').map(withinJwt)
  const issue = errors.find((candidate) => timeCheckOf(candidate)) ?? errors[0]
  if (!issue) return 'UNKNOWN_ERROR'

  const joseError = error.cause instanceof JoseError ? error.cause : undefined
  if (joseError?.cause !== undefined && issue.code === 'invalid_signature') {
    return (joseError.cause instanceof SdJwtError && joseError.cause.verificationErrorCode) || 'UNKNOWN_ERROR'
  }

  // The type metadata of an SD-JWT VC, below `typeMetadata`
  if (issue.path[0] === 'typeMetadata') return 'VCT_VERIFICATION_FAILED'

  const timeCheck = timeCheckOf(issue)
  if (timeCheck) return TIME_CHECK_ERROR_CODES[issue.keyBinding ? 'kbJwt' : 'jwt'][timeCheck]

  if (issue.code === 'invalid_argument' && !isSignatureIssue(issue)) {
    const argument = (issue.context as { argument?: string } | undefined)?.argument
    return (argument && ARGUMENT_ERROR_CODES[argument]) || 'UNKNOWN_ERROR'
  }
  // A check that could not run says nothing about the SD-JWT
  if (issue.code === 'unavailable' || issue.code === 'fetch_failed') return 'UNKNOWN_ERROR'

  if (issue.keyBinding) {
    if (issue.code === 'claim_value_mismatch' && issue.path[0] === 'sd_hash') return 'KEY_BINDING_SD_HASH_INVALID'
    if (issue.code === 'missing_value' && issue.path.length === 0) return 'KEY_BINDING_JWT_MISSING'
    return isMalformedJwt(issue) ? 'INVALID_JWT_FORMAT' : 'KEY_BINDING_SIGNATURE_INVALID'
  }

  if (isSignatureIssue(issue)) return 'INVALID_JWT_SIGNATURE'
  const [claim] = issue.path
  const expectedClaimCode = claim === undefined ? undefined : EXPECTED_CLAIM_ERROR_CODES[claim]
  if (issue.code === 'claim_value_mismatch') return expectedClaimCode ?? 'UNKNOWN_ERROR'
  if (issue.code === 'claim_missing') return expectedClaimCode ?? 'MISSING_REQUIRED_CLAIMS'
  return joseError ? 'INVALID_JWT_FORMAT' : 'INVALID_SD_JWT'
}

/**
 * Narrows an unknown caught value to an Error instance.
 */
export function ensureError(value: unknown): Error {
  if (value instanceof Error) return value
  if (typeof value === 'string') return new Error(value)
  return new Error(String(value))
}
