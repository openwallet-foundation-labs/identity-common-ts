import { ValidationError } from '@owf/identity-common'
import type { DcqlValidationIssue } from '../u-dcql.js'

/** A DCQL query, presentation or result does not validate, with the `issues` of the validation */
export class DcqlValidationError extends ValidationError<DcqlValidationIssue> {}
