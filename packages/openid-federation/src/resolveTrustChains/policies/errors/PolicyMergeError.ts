import { IdentityError, type IdentityErrorOptions } from '@owf/identity-common'
import type { MetadataPolicyOperator } from '../../../metadata'

export type PolicyOperatorMergeErrorDetails = {
  path: string
  operatorA: MetadataPolicyOperator
  operatorB: MetadataPolicyOperator
}

export class PolicyOperatorMergeError extends IdentityError {
  declare public readonly details: PolicyOperatorMergeErrorDetails

  constructor(message: string, options: IdentityErrorOptions & { details: PolicyOperatorMergeErrorDetails }) {
    super(message, options)
  }
}
