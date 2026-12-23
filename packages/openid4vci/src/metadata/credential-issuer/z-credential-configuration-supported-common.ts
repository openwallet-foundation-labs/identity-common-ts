import { zDataUrl, zHttpsUrl } from '@openid4vc/utils'
import { zNonEmptyString } from '@owf/identity-common'
import z from 'zod'
import { zKeyAttestationsRequired } from '../../key-attestation/z-key-attestation'

export const zImageUri = zHttpsUrl.or(zDataUrl)

// OpenID4VCI 1.0 Section 12.2.4 requires the `uri` of an image. Issuers omit it in practice, so an image
// without a `uri` is removed instead of rejecting the metadata.
export const hasImageUri = <Image extends { uri?: string }>(
  image: Image | undefined
): image is Image & { uri: string } => image?.uri !== undefined

const zCredentialConfigurationSupportedDisplayEntryWithOptionalImageUri = z
  .object({
    name: z.string(),
    locale: z.string().optional(),
    logo: z
      .object({
        uri: zImageUri.optional(),
        alt_text: z.string().optional(),
      })
      .loose()
      .optional(),
    description: z.string().optional(),
    background_color: z.string().optional(),
    background_image: z
      .object({
        uri: zImageUri.optional(),
      })
      .loose()
      .optional(),
    text_color: z.string().optional(),
  })
  .loose()

/**
 * The display when downgrading to draft 11, where the `uri` of the images is already renamed to `url`.
 */
export const zCredentialConfigurationSupportedDisplayDraft14To11 = z.array(
  zCredentialConfigurationSupportedDisplayEntryWithOptionalImageUri
)

const zCredentialConfigurationSupportedDisplay = z.array(
  zCredentialConfigurationSupportedDisplayEntryWithOptionalImageUri.transform(
    (entry): typeof entry & { logo?: { uri: string }; background_image?: { uri: string } } => {
      const { logo, background_image, ...rest } = entry
      return {
        ...rest,
        ...(hasImageUri(logo) ? { logo } : {}),
        ...(hasImageUri(background_image) ? { background_image } : {}),
      }
    }
  )
)

export const zCredentialConfigurationSupportedCommonCredentialMetadata = z
  .object({
    display: zCredentialConfigurationSupportedDisplay.optional(),
  })
  .loose()

export const zCredentialConfigurationSupportedCommon = z
  .object({
    format: zNonEmptyString,
    scope: zNonEmptyString.optional(),
    cryptographic_binding_methods_supported: z.array(z.string()).optional(),
    credential_signing_alg_values_supported: z.array(z.string()).or(z.array(z.number())).optional(),
    proof_types_supported: z
      .record(
        z.union([z.literal('jwt'), z.literal('attestation'), z.string()]),
        z.object({
          proof_signing_alg_values_supported: z.array(z.string()),
          key_attestations_required: zKeyAttestationsRequired.optional(),
        })
      )
      .optional(),
    credential_metadata: zCredentialConfigurationSupportedCommonCredentialMetadata.optional(),
  })
  .loose()

/**
 * Up until draft 15 `display` was a top-level property, which {@link zCredentialConfigurationSupportedCommon} accepts
 * without validating it. This also removes the images without a `uri` from a valid top-level `display`.
 */
export const zCredentialConfigurationSupportedCommonWithDraft15Display =
  zCredentialConfigurationSupportedCommon.transform((configuration): typeof configuration => {
    const display = zCredentialConfigurationSupportedDisplay.safeParse(configuration.display)
    return display.success ? { ...configuration, display: display.data } : configuration
  })

export const zCredentialConfigurationSupportedCommonDraft15 = z
  .object({
    format: zNonEmptyString,
    scope: zNonEmptyString.optional(),
    cryptographic_binding_methods_supported: z.array(z.string()).optional(),
    // Up until draft 15 it was an array of strings
    credential_signing_alg_values_supported: z.array(z.string()).optional(),
    proof_types_supported: z
      .record(
        z.union([z.literal('jwt'), z.literal('attestation'), z.string()]),
        z.object({
          proof_signing_alg_values_supported: z.array(z.string()),
          key_attestations_required: zKeyAttestationsRequired.optional(),
        })
      )
      .optional(),
    display: zCredentialConfigurationSupportedDisplay.optional(),

    // For typing purposes.
    credential_metadata: z.optional(z.never()),
  })
  .loose()
