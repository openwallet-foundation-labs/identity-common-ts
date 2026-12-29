import type { BaseSchema } from '@owf/identity-common'
import type { VerifiedSdJwt } from '@sd-jwt/core'
import type { ResolvedTypeMetadata } from './sd-jwt-vc-type-metadata-format'
import type { TypeMetadataVerificationResult } from './type-metadata-verification'
import type { zSdJwtVcDecodedPayload, zSdJwtVcHeader } from './z-sd-jwt-vc'

/** The result of verifying an SD-JWT VC, typed from the schemas the instance verifies with. */
export type VerificationResult<
  HeaderSchema extends BaseSchema = typeof zSdJwtVcHeader,
  DecodedPayloadSchema extends BaseSchema = typeof zSdJwtVcDecodedPayload,
> = VerifiedSdJwt<HeaderSchema, DecodedPayloadSchema> & {
  typeMetadata?: ResolvedTypeMetadata
  typeMetadataVerification?: TypeMetadataVerificationResult
}
