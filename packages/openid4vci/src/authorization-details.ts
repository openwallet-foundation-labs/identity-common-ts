import { Oauth2ErrorCodes, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { getCredentialConfigurationsMatchingRequestFormat } from './credential-request/credential-request-configurations'
import type { CredentialRequestFormatSpecific } from './credential-request/z-credential-request'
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
    const credentialConfigurationIdsForDetail =
      typeof authorizationDetail.credential_configuration_id === 'string' &&
      authorizationDetail.credential_configuration_id.length > 0
        ? [authorizationDetail.credential_configuration_id]
        : isCredentialRequestFormat(authorizationDetail)
          ? [
              Object.keys(
                getCredentialConfigurationsMatchingRequestFormat({
                  issuerMetadata,
                  requestFormat: authorizationDetail,
                })
              ).find((credentialConfigurationId) => credentialConfigurationId in credentialConfigurationsSupported),
            ].filter((credentialConfigurationId): credentialConfigurationId is string => !!credentialConfigurationId)
          : []

    if (credentialConfigurationIdsForDetail.length === 0) {
      throw invalidAuthorizationDetails(
        "Each 'authorization_details' entry must have a 'credential_configuration_id' or match a credential request format"
      )
    }

    return credentialConfigurationIdsForDetail.map((credentialConfigurationId) => {
      if (credentialConfigurationIds.has(credentialConfigurationId)) {
        throw invalidAuthorizationDetails(
          `Credential configuration '${credentialConfigurationId}' is requested more than once in 'authorization_details'`
        )
      }
      credentialConfigurationIds.add(credentialConfigurationId)

      return { type: 'openid_credential', credentialConfigurationId }
    })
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
): Configurations {
  if (!authorizationDetails) return {} as Configurations

  return Object.fromEntries(
    authorizationDetails.map(({ credentialConfigurationId }) => {
      const configuration = credentialConfigurationsSupported[credentialConfigurationId]
      if (!configuration) {
        throw invalidAuthorizationDetails(
          `Credential configuration '${credentialConfigurationId}' is not available for issuance`
        )
      }
      return [credentialConfigurationId, configuration]
    })
  ) as Configurations
}
