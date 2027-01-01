import { zNonEmptyString } from '@owf/identity-common'
import { zPublicJwkSet } from '@owf/jose'
import { z } from 'zod'
import { zLegacyVpFormats, zVpFormatsSupported } from './z-vp-formats-supported'

export const zWalletMetadata = z.object({
  presentation_definition_uri_supported: z.optional(z.boolean()),

  // Up until draft 26 the legacy format was used
  vp_formats_supported: z.optional(zVpFormatsSupported.or(zLegacyVpFormats)),

  // From before client_id_prefixes_supported
  client_id_schemes_supported: z.optional(z.array(zNonEmptyString)),

  // OpenID4VP 1.0 Section 10.1: profiles and extensions can define other values
  client_id_prefixes_supported: z.optional(z.array(zNonEmptyString)),

  // OpenID4VP 1.0 Section 5.10: the keys to encrypt the request object to
  jwks: z.optional(zPublicJwkSet),

  request_object_signing_alg_values_supported: z.optional(z.array(z.string())),
  authorization_encryption_alg_values_supported: z.optional(z.array(z.string())),
  authorization_encryption_enc_values_supported: z.optional(z.array(z.string())),
})

export type WalletMetadata = z.infer<typeof zWalletMetadata>
