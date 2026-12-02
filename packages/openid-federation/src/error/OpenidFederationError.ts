import { IdentityError, type IdentityErrorOptions } from '@owf/identity-common'
import type { ZodError } from 'zod'
import { PolicyErrorStage } from './PolicyErrorStage'

export class OpenidFederationError extends IdentityError {
  public constructor(
    public readonly errorCode: PolicyErrorStage,
    message?: string,
    options?: IdentityErrorOptions
  ) {
    super(message ?? '', options)
  }

  public static fromZodError(zodError: ZodError) {
    return new OpenidFederationError(PolicyErrorStage.Validation, undefined, { cause: zodError })
  }

  public static isMetadataPolicyCritError(error: unknown) {
    return error instanceof OpenidFederationError && error.errorCode === PolicyErrorStage.MetadataPolicyCrit
  }
}
