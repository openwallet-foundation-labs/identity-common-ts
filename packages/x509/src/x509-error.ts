import {
  type CommonValidationCode,
  IdentityError,
  type SchemaValidationCode,
  type ValidationIssueOf,
} from '@owf/identity-common'

/** An issue of `@owf/x509`, with a schema or common code */
export type X509ValidationIssue = ValidationIssueOf<CommonValidationCode | SchemaValidationCode>

/**
 * The error of `@owf/x509`, thrown when a certificate or CRL cannot be parsed or created. The code says
 * what failed, e.g. `invalid_format` for input that is not a certificate, `unsupported` for a signature
 * algorithm or key type, or `invalid_argument` for a template value that can't be used.
 */
export class X509Error extends IdentityError<X509ValidationIssue> {}
