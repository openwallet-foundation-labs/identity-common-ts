import type { SdJwtVcDecodedPayload } from './z-sd-jwt-vc'

/** The `status` claim of an SD-JWT VC, which references its entry in a Status List Token or another mechanism. */
export type SdJwtVcStatusReference = NonNullable<SdJwtVcDecodedPayload['status']>
