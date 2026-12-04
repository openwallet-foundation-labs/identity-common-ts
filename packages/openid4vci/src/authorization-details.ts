import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { getCredentialConfigurationsMatchingRequestFormat } from './credential-request/credential-request-configurations'
import type { CredentialRequestFormatSpecific } from './credential-request/z-credential-request'
import { zJwtVcJsonCredentialRequestDraft11To14 } from './formats/credential/w3c-vc/z-w3c-jwt-vc-json'
import { zJwtVcJsonLdCredentialRequestDraft11To14 } from './formats/credential/w3c-vc/z-w3c-jwt-vc-json-ld'
import { zLdpVcCredentialRequestDraft11To14 } from './formats/credential/w3c-vc/z-w3c-ldp-vc'
import type { CredentialConfigurationsSupportedWithFormats } from './metadata/credential-issuer/z-credential-issuer-metadata'
import type { IssuerMetadataResult } from './metadata/fetch-issuer-metadata'

/** An `openid_credential` authorization detail resolved to a credential configuration. */
export interface Openid4vciAuthorizationDetail {
  type: 'openid_credential'
  credentialConfigurationId: string
}

const invalidAuthorizationDetails = (description: string) =>
  new Oauth2ServerErrorResponseError({
    error: Oauth2ErrorCodes.InvalidAuthorizationDetails,
    error_description: description,
  })

const hasCredentialDefinition = (value: Record<string, unknown>) => {
  const credentialDefinition = value.credential_definition
  if (typeof credentialDefinition !== 'object' || credentialDefinition === null) return false

  const types = (credentialDefinition as Record<string, unknown>).type
  return Array.isArray(types) && types.length > 0 && types.every((type: unknown) => typeof type === 'string')
}

const isCredentialRequestFormat = (value: Record<string, unknown>): value is CredentialRequestFormatSpecific => {
  if (typeof value.format !== 'string') return false

  switch (value.format) {
    case 'jwt_vc_json':
      return hasCredentialDefinition(value)
    case 'jwt_vc_json-ld':
    case 'ldp_vc': {
      const credentialDefinition = value.credential_definition as Record<string, unknown> | undefined
      return (
        hasCredentialDefinition(value) &&
        Array.isArray(credentialDefinition?.['@context']) &&
        credentialDefinition['@context'].every((context) => typeof context === 'string')
      )
    }
    case 'vc+sd-jwt':
      return typeof value.vct === 'string' || hasCredentialDefinition(value)
    case 'mso_mdoc':
      return typeof value.doctype === 'string'
    default:
      return false
  }
}

const hasOwn = (object: object, key: string) => Object.getOwnPropertyDescriptor(object, key) !== undefined

const hasCredentialIssuerLocation = (value: Record<string, unknown>, credentialIssuer: string) =>
  value.locations === undefined ||
  (Array.isArray(value.locations) &&
    value.locations.every((location) => typeof location === 'string') &&
    value.locations.includes(credentialIssuer))

const draft11CredentialRequestFormatTransforms = {
  jwt_vc_json: zJwtVcJsonCredentialRequestDraft11To14,
  'jwt_vc_json-ld': zJwtVcJsonLdCredentialRequestDraft11To14,
  ldp_vc: zLdpVcCredentialRequestDraft11To14,
} as const

const getCredentialRequestFormat = (value: Record<string, unknown>): CredentialRequestFormatSpecific | undefined => {
  if (isCredentialRequestFormat(value)) return value
  if (typeof value.format !== 'string' || !hasOwn(draft11CredentialRequestFormatTransforms, value.format)) {
    return undefined
  }

  const result =
    draft11CredentialRequestFormatTransforms[
      value.format as keyof typeof draft11CredentialRequestFormatTransforms
    ].safeParse(value)
  return result.success ? (result.data as CredentialRequestFormatSpecific) : undefined
}

/**
 * Parse `openid_credential` authorization details from an Authorization or Token Request.
 *
 * Supports `credential_configuration_id` from OpenID4VCI 1.0 §5.1.1 and the format-based
 * representation from drafts 11–14.
 *
 * @throws {Oauth2ServerErrorResponseError} with `invalid_authorization_details`
 */
export function parseOpenid4vciAuthorizationDetails<
  Configurations extends CredentialConfigurationsSupportedWithFormats,
>(
  value: unknown,
  issuerMetadata: IssuerMetadataResult,
  credentialConfigurationsSupported: Configurations
): Openid4vciAuthorizationDetail[] | undefined {
  if (value === undefined) return undefined

  let authorizationDetails: unknown = value
  if (typeof authorizationDetails === 'string') {
    try {
      authorizationDetails = JSON.parse(authorizationDetails)
    } catch {
      throw invalidAuthorizationDetails("'authorization_details' must be a JSON array")
    }
  }

  if (!Array.isArray(authorizationDetails) || authorizationDetails.length === 0) {
    throw invalidAuthorizationDetails("'authorization_details' must be a non-empty array")
  }

  const credentialConfigurationIds = new Set<string>()
  return authorizationDetails.flatMap((detail) => {
    if (
      typeof detail !== 'object' ||
      detail === null ||
      (detail as Record<string, unknown>).type !== 'openid_credential'
    ) {
      throw invalidAuthorizationDetails("Each 'authorization_details' entry must be an 'openid_credential'")
    }

    const authorizationDetail = detail as Record<string, unknown>

    // OpenID4VCI 1.0 §5.1.1: locations scopes this detail to a Credential Issuer.
    if (!hasCredentialIssuerLocation(authorizationDetail, issuerMetadata.credentialIssuer.credential_issuer)) {
      throw invalidAuthorizationDetails(
        "Each 'authorization_details' entry with 'locations' must include the Credential Issuer Identifier"
      )
    }

    let credentialConfigurationId: string | undefined
    if (authorizationDetail.credential_configuration_id !== undefined) {
      credentialConfigurationId =
        typeof authorizationDetail.credential_configuration_id === 'string' &&
        authorizationDetail.credential_configuration_id.length > 0
          ? authorizationDetail.credential_configuration_id
          : undefined
    } else {
      const requestFormat = getCredentialRequestFormat(authorizationDetail)
      const matchingCredentialConfigurations = requestFormat
        ? Object.entries(
            getCredentialConfigurationsMatchingRequestFormat({
              issuerMetadata,
              requestFormat,
            })
          ).filter(([id]) => hasOwn(credentialConfigurationsSupported, id))
        : []
      const exactFormatMatches = matchingCredentialConfigurations.filter(
        ([, configuration]) => configuration.format === requestFormat?.format
      )
      const matchingCredentialConfigurationIds = (
        exactFormatMatches.length > 0 ? exactFormatMatches : matchingCredentialConfigurations
      ).map(([id]) => id)

      if (matchingCredentialConfigurationIds.length > 1) {
        throw invalidAuthorizationDetails(
          "Each format-based 'authorization_details' entry must match exactly one credential configuration"
        )
      }
      credentialConfigurationId = matchingCredentialConfigurationIds[0]
    }

    if (!credentialConfigurationId) {
      throw invalidAuthorizationDetails(
        "Each 'authorization_details' entry must have a 'credential_configuration_id' or match a credential request format"
      )
    }

    if (credentialConfigurationIds.has(credentialConfigurationId)) {
      throw invalidAuthorizationDetails(
        `Credential configuration '${credentialConfigurationId}' is requested more than once in 'authorization_details'`
      )
    }
    credentialConfigurationIds.add(credentialConfigurationId)

    return { type: 'openid_credential', credentialConfigurationId }
  })
}

/**
 * Select the configurations authorized by `authorization_details`.
 *
 * @throws {Oauth2ServerErrorResponseError} with `invalid_authorization_details`
 */
export function getCredentialConfigurationsForAuthorizationDetails<
  Configurations extends CredentialConfigurationsSupportedWithFormats,
>(
  authorizationDetails: Openid4vciAuthorizationDetail[] | undefined,
  credentialConfigurationsSupported: Configurations
): Partial<Configurations> {
  if (!authorizationDetails) return {}

  return Object.fromEntries(
    authorizationDetails.map(({ credentialConfigurationId }) => {
      const configuration = hasOwn(credentialConfigurationsSupported, credentialConfigurationId)
        ? credentialConfigurationsSupported[credentialConfigurationId]
        : undefined
      if (!configuration) {
        throw invalidAuthorizationDetails(
          `Credential configuration '${credentialConfigurationId}' is not available for issuance`
        )
      }
      return [credentialConfigurationId, configuration]
    })
  ) as Partial<Configurations>
}
