import { IdentityError } from './identity-error'
import type { CommonValidationCode, ValidationIssueOf } from './validation'

/**
 * IdentityCommonError is a custom error class for identity-common-related errors.
 */
export class IdentityCommonError extends IdentityError<ValidationIssueOf<CommonValidationCode>> {}
