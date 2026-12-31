import { IdentityError } from '@owf/identity-common'
import { X509Error, type X509ValidationIssue } from '@owf/x509'
import type { AccessCertificateValidationIssue } from './validate'

/**
 * AccessCertificateError is thrown when an access certificate cannot be parsed or created. An access
 * certificate that does not pass validation in an assert or create function throws it with the `issues`
 * of the validation. The message lists the errors among them. An error of `@owf/x509`, such as a
 * certificate that is not well-formed, has its issues and is the `cause`.
 */
export class AccessCertificateError extends IdentityError<AccessCertificateValidationIssue | X509ValidationIssue> {}

// An error of `@owf/x509` as one of this package, with its issues, so that it says the access certificate failed
export const asAccessCertificateError = (error: unknown, message: string) =>
  error instanceof X509Error ? new AccessCertificateError(message, { issues: error.issues, cause: error }) : error
