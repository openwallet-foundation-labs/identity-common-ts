import {
  type CommonValidationCode,
  IdentityError,
  type SchemaValidationCode,
  type ValidationIssueOf,
} from '@owf/identity-common'

/** An issue of `@owf/crypto`, with a schema or common code */
export type CryptoValidationIssue = ValidationIssueOf<CommonValidationCode | SchemaValidationCode>

/**
 * The error of `@owf/crypto`, with an issue for each failure. The code says what failed, e.g.
 * `unsupported` for a hash algorithm, `invalid_format` for a string that is not PEM, or
 * `invalid_argument` for an AES key or block that can't be used.
 */
export class CryptoError extends IdentityError<CryptoValidationIssue> {}
