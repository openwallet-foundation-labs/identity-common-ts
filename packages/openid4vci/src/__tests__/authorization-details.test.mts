import { type AuthorizationDetails, Oauth2ErrorCodes } from '@openid4vc/oauth2'
import { describe, expect, test } from 'vitest'
import {
  getCredentialConfigurationsForAuthorizationDetails,
  parseOpenid4vciAuthorizationDetails,
} from '../authorization-details'
import type { CredentialConfigurationsSupportedWithFormats } from '../metadata/credential-issuer/z-credential-issuer-metadata'
import type { IssuerMetadataResult } from '../metadata/fetch-issuer-metadata'
import { Openid4vciVersion } from '../version'

const credentialConfigurationsSupported = {
  universityDegree: {
    format: 'jwt_vc_json',
    credential_definition: {
      type: ['VerifiableCredential', 'UniversityDegreeCredential'],
    },
  },
  employee: {
    format: 'dc+sd-jwt',
    vct: 'EmployeeCredential',
  },
} satisfies CredentialConfigurationsSupportedWithFormats

const issuerMetadata = {
  authorizationServers: [],
  credentialIssuer: {
    credential_issuer: 'https://issuer.example.com',
    credential_endpoint: 'https://issuer.example.com/credential',
    credential_configurations_supported: credentialConfigurationsSupported,
  },
  knownCredentialConfigurations: credentialConfigurationsSupported,
  originalDraftVersion: Openid4vciVersion.V1,
} satisfies IssuerMetadataResult

const parseAuthorizationDetails = (authorizationDetails: AuthorizationDetails) =>
  parseOpenid4vciAuthorizationDetails(authorizationDetails, issuerMetadata)

describe('OpenID4VCI authorization details', () => {
  // OpenID4VCI 1.0 Section 5.1.1: authorization details name the requested credential configuration.
  test('parses a credential configuration authorization detail with claims', () => {
    const authorizationDetails = [
      {
        type: 'openid_credential',
        credential_configuration_id: 'employee',
        claims: [{ path: ['given_name'] }, { path: ['address', 'street_address'], mandatory: true }],
      },
    ]

    expect(parseAuthorizationDetails(authorizationDetails)).toEqual(authorizationDetails)
  })

  test('parses an authorization detail located at this issuer', () => {
    const authorizationDetails = [
      {
        type: 'openid_credential',
        credential_configuration_id: 'universityDegree',
        locations: [issuerMetadata.credentialIssuer.credential_issuer],
      },
    ]

    expect(parseAuthorizationDetails(authorizationDetails)).toEqual(authorizationDetails)
  })

  describe('with authorization_servers in the Credential Issuer metadata', () => {
    const metadataWithAuthorizationServers = {
      ...issuerMetadata,
      credentialIssuer: { ...issuerMetadata.credentialIssuer, authorization_servers: ['https://auth.example.com'] },
    }

    // OpenID4VCI 1.0 Section 5.1.1: locations MUST be set to the Credential Issuer Identifier
    test('parses an authorization detail located at this issuer', () => {
      const authorizationDetails = [
        {
          type: 'openid_credential',
          credential_configuration_id: 'employee',
          locations: [issuerMetadata.credentialIssuer.credential_issuer],
        },
      ]

      expect(parseOpenid4vciAuthorizationDetails(authorizationDetails, metadataWithAuthorizationServers)).toEqual(
        authorizationDetails
      )
    })

    test('rejects an authorization detail without locations', () => {
      expect(() =>
        parseOpenid4vciAuthorizationDetails(
          [{ type: 'openid_credential', credential_configuration_id: 'employee' }],
          metadataWithAuthorizationServers
        )
      ).toThrow(
        expect.objectContaining({
          errorResponse: expect.objectContaining({ error: Oauth2ErrorCodes.InvalidAuthorizationDetails }),
        })
      )
    })
  })

  test('returns undefined without authorization details', () => {
    expect(parseOpenid4vciAuthorizationDetails(undefined, issuerMetadata)).toBeUndefined()
  })

  test('returns only selected credential configurations', () => {
    expect(
      getCredentialConfigurationsForAuthorizationDetails(
        [{ type: 'openid_credential', credential_configuration_id: 'universityDegree' }],
        credentialConfigurationsSupported
      )
    ).toEqual({ universityDegree: credentialConfigurationsSupported.universityDegree })
  })

  test.each([
    ['an empty array', []],
    ['an unsupported detail type', [{ type: 'payment_initiation' }]],
    ['a detail without a credential configuration', [{ type: 'openid_credential' }]],
    // Drafts 11–14 identified the credential with a format instead of a credential configuration
    ['a format-based detail', [{ type: 'openid_credential', format: 'dc+sd-jwt', vct: 'EmployeeCredential' }]],
    ['empty claims', [{ type: 'openid_credential', credential_configuration_id: 'employee', claims: [] }]],
    [
      'claims without a path',
      [{ type: 'openid_credential', credential_configuration_id: 'employee', claims: [{ mandatory: true }] }],
    ],
    [
      'locations that omit the credential issuer',
      [
        {
          type: 'openid_credential',
          credential_configuration_id: 'universityDegree',
          locations: ['https://other-issuer.example.com'],
        },
      ],
    ],
    [
      'a duplicate credential configuration',
      [
        { type: 'openid_credential', credential_configuration_id: 'universityDegree' },
        { type: 'openid_credential', credential_configuration_id: 'universityDegree' },
      ],
    ],
  ])('rejects %s', (_description, authorizationDetails) => {
    expect(() => parseAuthorizationDetails(authorizationDetails)).toThrow(
      expect.objectContaining({
        errorResponse: expect.objectContaining({ error: Oauth2ErrorCodes.InvalidAuthorizationDetails }),
      })
    )
  })

  test('rejects inherited credential configuration identifiers', () => {
    expect(() =>
      getCredentialConfigurationsForAuthorizationDetails(
        [{ type: 'openid_credential', credential_configuration_id: 'constructor' }],
        {}
      )
    ).toThrow(
      expect.objectContaining({
        errorResponse: expect.objectContaining({
          error: Oauth2ErrorCodes.InvalidAuthorizationDetails,
          error_description: "Credential configuration 'constructor' is not available for issuance",
        }),
      })
    )
  })

  test('rejects a requested configuration that is not available for issuance', () => {
    const authorizationDetails = parseAuthorizationDetails([
      { type: 'openid_credential', credential_configuration_id: 'employee' },
    ])

    expect(() =>
      getCredentialConfigurationsForAuthorizationDetails(authorizationDetails, {
        universityDegree: credentialConfigurationsSupported.universityDegree,
      })
    ).toThrow(
      expect.objectContaining({
        errorResponse: expect.objectContaining({
          error: Oauth2ErrorCodes.InvalidAuthorizationDetails,
          error_description: "Credential configuration 'employee' is not available for issuance",
        }),
      })
    )
  })

  test('escapes the credential configuration identifier in the error description', () => {
    expect(() =>
      getCredentialConfigurationsForAuthorizationDetails(
        [{ type: 'openid_credential', credential_configuration_id: 'employee\nINFO forged log line' }],
        credentialConfigurationsSupported
      )
    ).toThrow(
      expect.objectContaining({
        errorResponse: expect.objectContaining({
          error_description: "Credential configuration 'employee\\nINFO forged log line' is not available for issuance",
        }),
      })
    )
  })
})
