import { Oauth2ErrorCodes } from '@openid4vc/oauth2'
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

const parseAuthorizationDetails = (authorizationDetails: unknown) =>
  parseOpenid4vciAuthorizationDetails(authorizationDetails, issuerMetadata, credentialConfigurationsSupported)

describe('OpenID4VCI authorization details', () => {
  // OpenID4VCI 1.0 §5.1.1: authorization details name the requested credential configuration.
  test('parses a JSON-encoded credential configuration authorization detail', () => {
    expect(
      parseAuthorizationDetails(
        JSON.stringify([{ type: 'openid_credential', credential_configuration_id: 'universityDegree' }])
      )
    ).toEqual([{ type: 'openid_credential', credentialConfigurationId: 'universityDegree' }])
  })

  test('parses an authorization detail located at this issuer', () => {
    expect(
      parseAuthorizationDetails([
        {
          type: 'openid_credential',
          credential_configuration_id: 'universityDegree',
          locations: [issuerMetadata.credentialIssuer.credential_issuer],
        },
      ])
    ).toEqual([{ type: 'openid_credential', credentialConfigurationId: 'universityDegree' }])
  })

  test('resolves a draft 12–14 format-based authorization detail', () => {
    expect(
      parseAuthorizationDetails([
        {
          type: 'openid_credential',
          format: 'jwt_vc_json',
          credential_definition: {
            type: ['VerifiableCredential', 'UniversityDegreeCredential'],
          },
        },
      ])
    ).toEqual([{ type: 'openid_credential', credentialConfigurationId: 'universityDegree' }])
  })

  test('resolves a draft 11 format-based authorization detail', () => {
    expect(
      parseAuthorizationDetails([
        {
          type: 'openid_credential',
          format: 'jwt_vc_json',
          types: ['VerifiableCredential', 'UniversityDegreeCredential'],
        },
      ])
    ).toEqual([{ type: 'openid_credential', credentialConfigurationId: 'universityDegree' }])
  })

  test('rejects a format-based detail that matches multiple credential configurations', () => {
    const configurations = {
      ...credentialConfigurationsSupported,
      universityDegreeCopy: credentialConfigurationsSupported.universityDegree,
    }
    const metadata = {
      ...issuerMetadata,
      credentialIssuer: {
        ...issuerMetadata.credentialIssuer,
        credential_configurations_supported: configurations,
      },
      knownCredentialConfigurations: configurations,
    }

    expect(() =>
      parseOpenid4vciAuthorizationDetails(
        [
          {
            type: 'openid_credential',
            format: 'jwt_vc_json',
            credential_definition: {
              type: ['VerifiableCredential', 'UniversityDegreeCredential'],
            },
          },
        ],
        metadata,
        configurations
      )
    ).toThrow('must match exactly one credential configuration')
  })

  test('prefers an exact format match over a compatible legacy SD-JWT match', () => {
    const configurations = {
      vcSdJwt: {
        format: 'vc+sd-jwt',
        vct: 'EmployeeCredential',
      },
      dcSdJwt: {
        format: 'dc+sd-jwt',
        vct: 'EmployeeCredential',
      },
    } satisfies CredentialConfigurationsSupportedWithFormats
    const metadata = {
      ...issuerMetadata,
      credentialIssuer: {
        ...issuerMetadata.credentialIssuer,
        credential_configurations_supported: configurations,
      },
      knownCredentialConfigurations: configurations,
    }

    expect(
      parseOpenid4vciAuthorizationDetails(
        [{ type: 'openid_credential', format: 'vc+sd-jwt', vct: 'EmployeeCredential' }],
        metadata,
        configurations
      )
    ).toEqual([{ type: 'openid_credential', credentialConfigurationId: 'vcSdJwt' }])
  })

  test('returns only selected credential configurations', () => {
    expect(
      getCredentialConfigurationsForAuthorizationDetails(
        [{ type: 'openid_credential', credentialConfigurationId: 'universityDegree' }],
        credentialConfigurationsSupported
      )
    ).toEqual({ universityDegree: credentialConfigurationsSupported.universityDegree })
  })

  test.each([
    ['an invalid JSON string', '['],
    ['an empty array', []],
    ['an unsupported detail type', [{ type: 'payment_initiation' }]],
    ['a format without its required properties', [{ type: 'openid_credential', format: 'jwt_vc_json' }]],
    ['a non-array locations value', [{ type: 'openid_credential', locations: 'https://issuer.example.com' }]],
    ['locations with a non-string member', [{ type: 'openid_credential', locations: [1] }]],
    [
      'locations that omit the credential issuer',
      [{ type: 'openid_credential', locations: ['https://other-issuer.example.com'] }],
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
        [{ type: 'openid_credential', credentialConfigurationId: 'constructor' }],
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
})
