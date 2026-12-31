import {
  type CommonValidationCode,
  IdentityError,
  type SchemaValidationCode,
  type ValidationIssueOf,
} from '@owf/identity-common'

/** An issue of `@owf/jose`, with a schema or common code */
export type JoseValidationIssue = ValidationIssueOf<CommonValidationCode | SchemaValidationCode>

/**
 * The error of `@owf/jose`, with an issue for each failure. The code says what failed, e.g.
 * `invalid_format` for a token that is not well-formed, `invalid_signature` for a signature that does
 * not verify, or `invalid_argument` for an option that can't be used. The path says where.
 */
export class JoseError extends IdentityError<JoseValidationIssue> {}
