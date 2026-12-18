import { IdentityError, type IdentityErrorOptions } from '@owf/identity-common'
export type PolicyValidationErrorDetails = {
  path: string
  policyValue: unknown
  targetValue: unknown
}

export class PolicyValidationError extends IdentityError {
  declare public readonly details: PolicyValidationErrorDetails

  public constructor(message: string, options: IdentityErrorOptions & { details: PolicyValidationErrorDetails }) {
    super(message, options)
  }
}
