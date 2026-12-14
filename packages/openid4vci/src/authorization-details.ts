import {
  type AuthorizationDetails,
  Oauth2ErrorCodes,
  Oauth2ServerErrorResponseError,
  zAuthorizationDetail,
} from '@openid4vc/oauth2'
import {
  addValidationIssue,
  errorMessageValue,
  parseWithSchema,
  validationErrorMessage,
  zNonEmptyString,
} from '@owf/identity-common'
import z from 'zod'
import { zIssuerMetadataClaimsDescription } from './metadata/credential-issuer/z-claims-description'
import type { CredentialConfigurationsSupportedWithFormats } from './metadata/credential-issuer/z-credential-issuer-metadata'
import type { IssuerMetadataResult } from './metadata/fetch-issuer-metadata'

// OpenID4VCI 1.0 Section 5.1.1
export const zOpenid4vciAuthorizationDetail = zAuthorizationDetail.extend({
  type: z.literal('openid_credential'),
  credential_configuration_id: zNonEmptyString,
  claims: z.optional(z.array(zIssuerMetadataClaimsDescription).nonempty()),
})
/** An `openid_credential` authorization detail of OpenID4VCI 1.0 Section 5.1.1. */
export type Openid4vciAuthorizationDetail = z.infer<typeof zOpenid4vciAuthorizationDetail>

const zOpenid4vciAuthorizationDetails = z
  .array(zOpenid4vciAuthorizationDetail)
  .nonempty()
  .superRefine((authorizationDetails, ctx) => {
    const credentialConfigurationIds = new Set<string>()
    for (const [index, { credential_configuration_id }] of authorizationDetails.entries()) {
      if (credentialConfigurationIds.has(credential_configuration_id)) {
        addValidationIssue(ctx, {
          code: 'invalid_value',
          path: [index, 'credential_configuration_id'],
          message: `Credential configuration '${credential_configuration_id}' is requested more than once`,
        })
      }
      credentialConfigurationIds.add(credential_configuration_id)
    }
  })

const invalidAuthorizationDetails = (description: string) =>
  new Oauth2ServerErrorResponseError({
    error: Oauth2ErrorCodes.InvalidAuthorizationDetails,
    error_description: description,
  })

/**
 * Parse the `openid_credential` authorization details of an Authorization or Token Request, as parsed by
 * the request parsers of `@openid4vc/oauth2`.
 *
 * @throws {Oauth2ServerErrorResponseError} with `invalid_authorization_details`
 */
export function parseOpenid4vciAuthorizationDetails(
  authorizationDetails: AuthorizationDetails | undefined,
  issuerMetadata: IssuerMetadataResult
): Openid4vciAuthorizationDetail[] | undefined {
  if (authorizationDetails === undefined) return undefined

  const parsedAuthorizationDetails = parseWithSchema(zOpenid4vciAuthorizationDetails, authorizationDetails)
  if (!parsedAuthorizationDetails.success) {
    throw invalidAuthorizationDetails(
      validationErrorMessage("Invalid 'authorization_details'.", parsedAuthorizationDetails.issues)
    )
  }

  // OpenID4VCI 1.0 Section 5.1.1: locations scopes the authorization detail to a Credential Issuer, and must be
  // set to the Credential Issuer Identifier when the Credential Issuer metadata contains authorization_servers.
  const { credential_issuer: credentialIssuer, authorization_servers } = issuerMetadata.credentialIssuer
  for (const { locations } of parsedAuthorizationDetails.data) {
    if (locations ? !locations.includes(credentialIssuer) : authorization_servers) {
      throw invalidAuthorizationDetails(
        authorization_servers
          ? "Each 'authorization_details' entry must have 'locations' with the Credential Issuer Identifier"
          : "Each 'authorization_details' entry with 'locations' must include the Credential Issuer Identifier"
      )
    }
  }

  return parsedAuthorizationDetails.data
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
    authorizationDetails.map(({ credential_configuration_id }) => {
      // Only own properties, so an inherited key such as 'constructor' is not a configuration
      const configuration = Object.getOwnPropertyDescriptor(
        credentialConfigurationsSupported,
        credential_configuration_id
      )?.value
      if (!configuration) {
        throw invalidAuthorizationDetails(
          `Credential configuration '${errorMessageValue(credential_configuration_id)}' is not available for issuance`
        )
      }
      return [credential_configuration_id, configuration]
    })
  ) as Partial<Configurations>
}
