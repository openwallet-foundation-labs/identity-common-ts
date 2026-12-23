import {
  type CommonValidationCode,
  IdentityError,
  type SchemaValidationCode,
  type ValidationIssueOf,
} from '@owf/identity-common'

/** An issue of `@owf/cose`, with a schema or common code */
export type CoseValidationIssue = ValidationIssueOf<CommonValidationCode | SchemaValidationCode>

/**
 * The error of `@owf/cose`, for COSE and CBOR alike, with an issue for each failure. The code says what
 * failed, e.g. `invalid_format` for bytes that are not CBOR, `invalid_signature` for a signature or tag
 * that does not verify, or `invalid_argument` for an option that can't be used. The path says where.
 */
export class CoseError extends IdentityError<CoseValidationIssue> {}
