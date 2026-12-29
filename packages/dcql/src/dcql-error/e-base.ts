import { type CommonValidationCode, IdentityError, type ValidationIssueOf } from '@owf/identity-common'
import type { DcqlValidationIssue } from '../u-dcql.js'

/**
 * The error of the `dcql` package, with an issue for each failure. The code says what failed, e.g. a schema
 * code or `unknown_claim_id` for input that is not a valid DCQL query, or `invalid_argument` for an
 * argument that can't be used. The path says where.
 */
export class DcqlError extends IdentityError<DcqlValidationIssue | ValidationIssueOf<CommonValidationCode>> {}
