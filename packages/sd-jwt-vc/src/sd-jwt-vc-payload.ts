import type z from 'zod'
import type { zSdJwtVcDecodedPayload } from './z-sd-jwt-vc'

/**
 * The claims of an SD-JWT VC, as they are issued and as they are once the disclosures are processed.
 *
 * Derived from {@link zSdJwtVcDecodedPayload}, which documents the claims.
 */
export type SdJwtVcPayload = z.input<typeof zSdJwtVcDecodedPayload>
