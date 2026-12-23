import { IdentityError } from './identity-error'
import type { CommonValidationCode, SchemaValidationCode, ValidationIssue, ValidationIssueOf } from './validation'

/**
 * The error of `@owf/identity-common`, e.g. for an encoding that doesn't decode (`invalid_format`)
 */
export class IdentityCommonError<
  Issue extends ValidationIssue = ValidationIssueOf<CommonValidationCode | SchemaValidationCode>,
> extends IdentityError<Issue> {}
