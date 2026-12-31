import { type InferOutputUnion, type Simplify, zHttpsUrl } from '@openid4vc/utils'
import { addValidationIssue, unionParams, zNonEmptyString, zodErrorMap } from '@owf/identity-common'
import {
  coseAlgorithmsToJwaSignatureAlgorithms,
  jwaSignatureAlgorithmsToCoseAlgorithms,
  zJweAlg,
  zJwk,
} from '@owf/jose'
import z from 'zod'
import {
  type CredentialFormatIdentifier,
  zJwtVcJsonCredentialIssuerMetadata,
  zJwtVcJsonCredentialIssuerMetadataDraft11To14,
  zJwtVcJsonCredentialIssuerMetadataDraft14,
  zJwtVcJsonCredentialIssuerMetadataDraft14To11,
  zJwtVcJsonCredentialIssuerMetadataDraft15,
  zJwtVcJsonFormatIdentifier,
  zJwtVcJsonLdCredentialIssuerMetadata,
  zJwtVcJsonLdCredentialIssuerMetadataDraft11To14,
  zJwtVcJsonLdCredentialIssuerMetadataDraft14,
  zJwtVcJsonLdCredentialIssuerMetadataDraft14To11,
  zJwtVcJsonLdCredentialIssuerMetadataDraft15,
  zJwtVcJsonLdFormatIdentifier,
  zLdpVcCredentialIssuerMetadata,
  zLdpVcCredentialIssuerMetadataDraft11To14,
  zLdpVcCredentialIssuerMetadataDraft14,
  zLdpVcCredentialIssuerMetadataDraft14To11,
  zLdpVcCredentialIssuerMetadataDraft15,
  zLdpVcFormatIdentifier,
  zLegacySdJwtVcCredentialIssuerMetadataDraft14,
  zMsoMdocCredentialIssuerMetadata,
  zMsoMdocCredentialIssuerMetadataDraft14,
  zMsoMdocCredentialIssuerMetadataDraft15,
  zMsoMdocFormatIdentifier,
  zSdJwtDcCredentialIssuerMetadata,
  zSdJwtDcCredentialIssuerMetadataDraft15,
  zSdJwtDcFormatIdentifier,
} from '../../formats/credential'
import { zLegacySdJwtVcCredentialIssuerMetadataV1 } from '../../formats/credential/sd-jwt-vc/z-sd-jwt-vc'
import {
  zSdJwtW3VcCredentialIssuerMetadata,
  zSdJwtW3VcCredentialIssuerMetadataDraft15,
} from '../../formats/credential/w3c-vc/z-w3c-sd-jwt-vc'
import { Openid4vciVersion } from '../../version'
import { claimsObjectToClaimsArray } from './credential-configurations'
import {
  hasImageUri,
  type zCredentialConfigurationSupportedCommon,
  zCredentialConfigurationSupportedCommonDraft15,
  zCredentialConfigurationSupportedCommonWithDraft15Display,
  zImageUri,
} from './z-credential-configuration-supported-common'
import { zIssuerInfo } from './z-issuer-info'

const allCredentialIssuerMetadataFormats = [
  zSdJwtDcCredentialIssuerMetadata,
  zMsoMdocCredentialIssuerMetadata,
  zJwtVcJsonLdCredentialIssuerMetadata,
  zLdpVcCredentialIssuerMetadata,
  zJwtVcJsonCredentialIssuerMetadata,
  zSdJwtW3VcCredentialIssuerMetadata,
  zSdJwtW3VcCredentialIssuerMetadataDraft15,
  zLegacySdJwtVcCredentialIssuerMetadataV1,
  zSdJwtDcCredentialIssuerMetadataDraft15,
  zMsoMdocCredentialIssuerMetadataDraft15,
  zJwtVcJsonLdCredentialIssuerMetadataDraft15,
  zLdpVcCredentialIssuerMetadataDraft15,
  zJwtVcJsonCredentialIssuerMetadataDraft15,
  zMsoMdocCredentialIssuerMetadataDraft14,
  zLegacySdJwtVcCredentialIssuerMetadataDraft14,
  zJwtVcJsonLdCredentialIssuerMetadataDraft14,
  zLdpVcCredentialIssuerMetadataDraft14,
  zJwtVcJsonCredentialIssuerMetadataDraft14,
] as const

// The issues of a nested parse are passed on as they are. Parse like `parseWithSchema`, so they
// have its messages and the input that tells a `missing_value` from an `invalid_type`.
const nestedParseParams = { reportInput: true, error: zodErrorMap }

type CredentialIssuerMetadataFormatValidator = (typeof allCredentialIssuerMetadataFormats)[number]
export const allCredentialIssuerMetadataFormatIdentifiers = allCredentialIssuerMetadataFormats.map(
  (format) => format.shape.format.value
)

export const zCredentialConfigurationSupportedWithFormats = z
  .union([zCredentialConfigurationSupportedCommonWithDraft15Display, zCredentialConfigurationSupportedCommonDraft15])
  .transform((data, ctx) => {
    // No additional validation for unknown formats
    if (!allCredentialIssuerMetadataFormatIdentifiers.includes(data.format as CredentialFormatIdentifier)) return data

    const validators = allCredentialIssuerMetadataFormats.filter(
      (formatValidator) => formatValidator.shape.format.value === data.format
    ) as CredentialIssuerMetadataFormatValidator[]

    const result = z
      // We use object and passthrough as otherwise the non-format specific properties will be stripped
      .object({})
      .loose()
      .and(
        validators.length > 1
          ? z.union(
              validators as [
                CredentialIssuerMetadataFormatValidator,
                CredentialIssuerMetadataFormatValidator,
                ...CredentialIssuerMetadataFormatValidator[],
              ]
            )
          : validators[0]
      )
      .safeParse(data, nestedParseParams)

    if (result.success) {
      return result.data as Simplify<typeof result.data & typeof data>
    }

    for (const issue of result.error.issues) ctx.addIssue({ ...issue })

    return z.NEVER
  })

type CredentialConfigurationSupportedCommon = z.infer<typeof zCredentialConfigurationSupportedCommon>
export type CredentialConfigurationSupportedFormatSpecific = InferOutputUnion<typeof allCredentialIssuerMetadataFormats>
export type CredentialConfigurationSupportedWithFormats = CredentialConfigurationSupportedFormatSpecific &
  CredentialConfigurationSupportedCommon
export type CredentialConfigurationsSupportedWithFormats = Record<string, CredentialConfigurationSupportedWithFormats>

export type CredentialConfigurationSupported = z.infer<typeof zCredentialConfigurationSupportedWithFormats>
export type CredentialConfigurationsSupported = Record<string, CredentialConfigurationSupported>

const zCredentialIssuerMetadataDisplayEntry = z
  .object({
    name: z.string().optional(),
    locale: z.string().optional(),
    logo: z
      .object({
        uri: zImageUri.optional(),
        alt_text: z.string().optional(),
      })
      .loose()
      .optional(),
  })
  .loose()
  .transform((entry): typeof entry & { logo?: { uri: string } } => {
    const { logo, ...rest } = entry
    return hasImageUri(logo) ? { ...rest, logo } : rest
  })
export type CredentialIssuerMetadataDisplayEntry = z.infer<typeof zCredentialIssuerMetadataDisplayEntry>

export const zCredentialRequestEncryptionJwk = zJwk.safeExtend({
  kid: zNonEmptyString,
  alg: zJweAlg,
})
export type CredentialRequestEncryptionJwk = z.infer<typeof zCredentialRequestEncryptionJwk>

export type CredentialIssuerMetadata = z.infer<typeof zCredentialIssuerMetadataDraft14Draft15V1>
export const zCredentialIssuerMetadataDraft14Draft15V1 = z
  .object({
    credential_issuer: zHttpsUrl,
    authorization_servers: z.array(zHttpsUrl).optional(),
    credential_endpoint: zHttpsUrl,
    deferred_credential_endpoint: zHttpsUrl.optional(),
    notification_endpoint: zHttpsUrl.optional(),

    // Added after draft 14, but needed for proper
    nonce_endpoint: zHttpsUrl.optional(),
    credential_response_encryption: z
      .object({
        alg_values_supported: z.array(z.string()),
        enc_values_supported: z.array(z.string()),
        zip_values_supported: z.array(z.string()).optional(),
        encryption_required: z.boolean(),
      })
      .loose()
      .optional(),
    credential_request_encryption: z
      .object({
        jwks: z
          .object({
            keys: z.array(zCredentialRequestEncryptionJwk).min(1),
          })
          .loose()
          .superRefine(({ keys }, ctx) => {
            const keyIds = new Set<string>()
            for (const [index, key] of keys.entries()) {
              if (keyIds.has(key.kid)) {
                addValidationIssue(ctx, {
                  code: 'invalid_value',
                  message: `Duplicate JWK kid '${key.kid}'`,
                  path: ['keys', index, 'kid'],
                })
              }
              keyIds.add(key.kid)
            }
          }),
        enc_values_supported: z.array(z.string()).min(1),
        zip_values_supported: z.array(z.string()).min(1).optional(),
        encryption_required: z.boolean(),
      })
      .loose()
      .optional(),
    batch_credential_issuance: z
      .object({
        // OpenID4VCI 1.0 Section 12.2.4: an integer that MUST be 2 or greater
        batch_size: z.number().int().min(2),
      })
      .loose()
      .optional(),
    display: z.array(zCredentialIssuerMetadataDisplayEntry).optional(),
    // ETSI TS 119 472-3 extension for issuer attestations
    issuer_info: zIssuerInfo.optional(),
    credential_configurations_supported: z.record(
      z.string(),
      zCredentialConfigurationSupportedCommonWithDraft15Display
    ),
  })
  .loose()

// Transforms credential supported to credential configuration supported format
// Ignores unknown formats
export const zCredentialConfigurationSupportedDraft11ToV1 = z
  .object({
    id: z.string().optional(),
    format: zNonEmptyString,
    cryptographic_suites_supported: z.array(z.string()).optional(),
    display: z
      .array(
        z
          .object({
            logo: z
              .object({
                url: zImageUri.optional(),
              })
              .loose()
              .optional(),
            background_image: z
              .object({
                url: zImageUri.optional(),
              })
              .loose()
              .optional(),
          })
          .loose()
      )
      .optional(),
    claims: z
      .any()
      .transform((claims) => claimsObjectToClaimsArray(claims))
      .optional(),
  })
  .loose()
  .transform(({ cryptographic_suites_supported, display, claims, id, format, ...rest }) => ({
    ...rest,
    format: format === 'vc+sd-jwt' && rest.vct ? 'dc+sd-jwt' : format,
    ...(cryptographic_suites_supported
      ? {
          credential_signing_alg_values_supported:
            // For mso_mdoc, transform JWA signature algorithm strings to fully-specified COSE algorithm numbers
            format === zMsoMdocFormatIdentifier.value
              ? jwaSignatureAlgorithmsToCoseAlgorithms(cryptographic_suites_supported)
              : cryptographic_suites_supported,
        }
      : {}),
    ...(claims || display
      ? {
          credential_metadata: {
            ...(claims ? { claims } : {}),
            ...(display
              ? {
                  display: display.map(({ logo, background_image, ...displayRest }) => ({
                    ...displayRest,
                    // url became uri and also required
                    // so if there's no url in the logo, we remove the whole logo object
                    ...(logo?.url
                      ? {
                          // TODO: we should add the other params from logo as well
                          logo: {
                            uri: logo.url,
                          },
                        }
                      : {}),

                    // TODO: we should add the other params from background_image as well
                    // url became uri and also required
                    // so if there's no url in the background_image, we remove the whole logo object
                    ...(background_image?.url
                      ? {
                          background_image: {
                            uri: background_image.url,
                          },
                        }
                      : {}),
                  })),
                }
              : {}),
          },
        }
      : {}),
  }))
  .transform((data, ctx): unknown => {
    const formatSpecificTransformations = {
      [zLdpVcFormatIdentifier.value]: zLdpVcCredentialIssuerMetadataDraft11To14,
      [zJwtVcJsonFormatIdentifier.value]: zJwtVcJsonCredentialIssuerMetadataDraft11To14,
      [zJwtVcJsonLdFormatIdentifier.value]: zJwtVcJsonLdCredentialIssuerMetadataDraft11To14,
    } as const

    if (!Object.keys(formatSpecificTransformations).includes(data.format)) return data

    const schema = formatSpecificTransformations[data.format as keyof typeof formatSpecificTransformations]
    const result = schema.safeParse(data, nestedParseParams)
    if (result.success) return result.data
    for (const issue of result.error.issues) ctx.addIssue({ ...issue })
    return z.NEVER
  })
  .pipe(zCredentialConfigurationSupportedWithFormats)

// Transforms credential configuration supported from draft 16 to draft 15
const zCredentialConfigurationSupportedV1ToDraft15 = zCredentialConfigurationSupportedWithFormats.transform(
  ({ credential_metadata, ...rest }) => ({
    ...credential_metadata,
    ...rest,
  })
)

// Transforms credential configuration supported to credentials_supported format
// Ignores unknown formats
const zCredentialConfigurationSupportedV1ToDraft11 = zCredentialConfigurationSupportedV1ToDraft15
  .transform((configuration, ctx) => {
    // The id is the key of the credential configuration (see zCredentialIssuerMetadataWithDraft11), so only an empty one is missing
    if (!configuration.id || typeof configuration.id !== 'string') {
      addValidationIssue(ctx, {
        code: 'missing_value',
        path: ['id'],
        message: 'Missing required id field',
        context: { expected: 'string' },
      })
      return z.NEVER
    }

    return {
      ...configuration,
      id: configuration.id,
      // We remove claims when downgrading to draft 11
      claims: undefined,
    }
  })
  .transform(
    ({
      id,
      credential_signing_alg_values_supported,
      display,
      proof_types_supported,
      scope,
      format,
      claims,
      ...rest
    }): unknown => ({
      ...rest,
      // vc+sd-jwt was changed to dc+sd-jwt in draft 15
      format: format === 'dc+sd-jwt' ? 'vc+sd-jwt' : format,
      ...(credential_signing_alg_values_supported
        ? {
            cryptographic_suites_supported:
              // For mso_mdoc, transform fully-specified COSE algorithm numbers to JWA signature algorithm strings
              format === zMsoMdocFormatIdentifier.value &&
              typeof credential_signing_alg_values_supported[0] === 'number'
                ? coseAlgorithmsToJwaSignatureAlgorithms(credential_signing_alg_values_supported as number[])
                : credential_signing_alg_values_supported,
          }
        : {}),
      ...(display
        ? {
            display: display.map(({ logo, background_image, ...displayRest }) => {
              const { uri: logoUri, ...logoRest } = logo ?? {}
              const { uri: backgroundImageUri, ...backgroundImageRest } = background_image ?? {}
              return {
                ...displayRest,
                // draft 11 uses url, draft 13/14 uses uri
                ...(logoUri ? { logo: { url: logoUri, ...logoRest } } : {}),
                // draft 11 uses url, draft 13/14 uses uri
                ...(backgroundImageUri
                  ? { background_image: { url: backgroundImageUri, ...backgroundImageRest } }
                  : {}),
              }
            }),
          }
        : {}),
      id,
    })
  )
  .pipe(
    z.union([
      zLdpVcCredentialIssuerMetadataDraft14To11,
      zJwtVcJsonCredentialIssuerMetadataDraft14To11,
      zJwtVcJsonLdCredentialIssuerMetadataDraft14To11,
      // To handle unrecognized formats and not error immediately we allow the common format as well
      // but they can't use any of the format identifiers that have a specific transformation. This way if a format is
      // has a transformation it NEEDS to use the format specific transformation, and otherwise we fall back to the common validation
      z
        .object({
          format: zNonEmptyString.superRefine((format, ctx) => {
            const transformed: string[] = [
              zLdpVcFormatIdentifier.value,
              zJwtVcJsonFormatIdentifier.value,
              zJwtVcJsonLdFormatIdentifier.value,
            ]
            if (!transformed.includes(format)) return
            addValidationIssue(ctx, {
              code: 'invalid_value',
              message: `A credential configuration with format '${format}' must match the schema of that format`,
            })
          }),
        })
        .loose(),
    ])
  )

export const zCredentialIssuerMetadataDraft11ToV1 = z
  .object({
    authorization_server: z.string().optional(),
    credential_request_encryption: z.never().optional(),
    display: z
      .array(
        z
          .object({
            logo: z
              .object({})
              .loose()
              // Draft 11 issuers use url, which became uri. An invalid url was never rejected here, so it is not copied
              .transform((logo) =>
                logo.uri === undefined && zImageUri.safeParse(logo.url).success ? { ...logo, uri: logo.url } : logo
              )
              .optional(),
          })
          .loose()
      )
      .optional(),
    credentials_supported: z.array(
      z
        .object({
          id: z.string().optional(),
        })
        .loose()
    ),
  })
  .loose()
  .transform(({ authorization_server, credentials_supported, ...rest }): unknown => {
    return {
      ...rest,
      ...(authorization_server ? { authorization_servers: [authorization_server] } : {}),
      // Go from array to map but keep v11 structure
      credential_configurations_supported: Object.fromEntries(
        credentials_supported
          .map((supported) => (supported.id ? ([supported.id, supported] as const) : undefined))
          .filter((i): i is Exclude<typeof i, undefined> => i !== undefined)
      ),
    }
  })
  .pipe(
    z
      .object({
        // Update from v11 structure to v14 structure
        credential_configurations_supported: z.record(
          z.string(),
          zCredentialConfigurationSupportedDraft11ToV1 as z.ZodType
        ),
      })
      .loose()
  )
  .pipe(zCredentialIssuerMetadataDraft14Draft15V1)

/**
 * Typing is a bit off on this one
 */
export type CredentialIssuerMetadataDraft11 = Simplify<
  CredentialIssuerMetadata & {
    authorization_server?: string
    credentials_supported: z.infer<typeof zCredentialConfigurationSupportedV1ToDraft11>[]
  }
>

export const zCredentialIssuerMetadataWithDraft11 = zCredentialIssuerMetadataDraft14Draft15V1
  .transform((issuerMetadata): unknown => ({
    ...issuerMetadata,
    ...(issuerMetadata.authorization_servers ? { authorization_server: issuerMetadata.authorization_servers[0] } : {}),
    credentials_supported: Object.entries(issuerMetadata.credential_configurations_supported).map(
      ([id, value]) =>
        ({
          ...value,
          id,
        }) as (typeof issuerMetadata)['credential_configurations_supported'][typeof id]
    ),
  }))
  .pipe(
    zCredentialIssuerMetadataDraft14Draft15V1.extend({
      credentials_supported: z.array(zCredentialConfigurationSupportedV1ToDraft11),
    })
  )

export const zCredentialIssuerMetadata = z.union(
  [
    // First prioritize draft 16/15/14 (and 13)
    zCredentialIssuerMetadataDraft14Draft15V1,
    // Then try parsing draft 11 and transform into draft 16
    zCredentialIssuerMetadataDraft11ToV1,
  ],
  unionParams('Invalid credential issuer metadata', ['OpenID4VCI 1.0 or drafts 13 to 15', 'OpenID4VCI draft 11'])
)

export const zCredentialIssuerMetadataWithDraftVersion = z.union(
  [
    zCredentialIssuerMetadataDraft14Draft15V1.transform((credentialIssuerMetadata) => {
      const credentialConfigurations = Object.values(credentialIssuerMetadata.credential_configurations_supported)

      const isDraft15 = credentialConfigurations.some((configuration) => {
        const knownConfiguration = configuration as CredentialConfigurationSupportedWithFormats

        // Added in draft 15, it's not possible to detect with 100% guarantee
        if (knownConfiguration.format === zSdJwtDcFormatIdentifier.value) return true
        if (Array.isArray(knownConfiguration.claims)) return true
        if (
          Object.values(knownConfiguration.proof_types_supported ?? {}).some(
            (proofType) => proofType.key_attestations_required !== undefined
          )
        )
          return true

        // For now we assume draft 14 if we don't have any evidence it's draft 15
        return false
      })

      // we assume V1 is used when we detect V1
      const isV1 =
        credentialIssuerMetadata.credential_request_encryption !== undefined ||
        credentialConfigurations.some(
          (configuration) =>
            // Added in draft 16, but since there's no other breaking changes
            configuration.credential_metadata ||
            // Was changed to COSE algorithms in Draft 16 (which we detect as v1)
            (configuration.format === 'mso_mdoc' &&
              configuration.credential_signing_alg_values_supported?.some((supported) => typeof supported === 'number'))
        )

      return {
        credentialIssuerMetadata,
        originalDraftVersion: isV1
          ? Openid4vciVersion.V1
          : isDraft15
            ? Openid4vciVersion.Draft15
            : Openid4vciVersion.Draft14,
      }
    }),
    // Then try parsing draft 11 and transform into draft 16
    zCredentialIssuerMetadataDraft11ToV1.transform((credentialIssuerMetadata) => ({
      credentialIssuerMetadata,
      originalDraftVersion: Openid4vciVersion.Draft11,
    })),
  ],
  unionParams('Invalid credential issuer metadata', ['OpenID4VCI 1.0 or drafts 13 to 15', 'OpenID4VCI draft 11'])
)
