import { parseWithSchema, zodErrorMap } from '@owf/identity-common'
import { describe, expect, expectTypeOf, test } from 'vitest'
import type z from 'zod'
import type { $ZodIssueInvalidUnion } from 'zod/v4/core'
import {
  zCredentialConfigurationSupportedWithFormats,
  zCredentialIssuerMetadata,
  zCredentialIssuerMetadataDraft11ToV1,
  zCredentialIssuerMetadataDraft14Draft15V1,
  zCredentialIssuerMetadataWithDraft11,
  zCredentialIssuerMetadataWithDraftVersion,
} from '../../../metadata/credential-issuer/z-credential-issuer-metadata'
import { Openid4vciVersion } from '../../../version'
import { paradymDraft13, paradymDraft13ParsedCredentialIssuerMetadata } from '../../__fixtures__/paradym'

// RFC 7517 Appendix A.1
const ecPublicJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: 'MKBCTNIcKUSDii11ySs3526iDZ8AiTo7Tu6KPAqv7D4',
  y: '4Etl6SRW2YiLUrN5vfvVHuhp7x8PxltmWWlbbM4IFyM',
}

describe('Credential Issuer Metadata', () => {
  test('should parse credential configurations supported with format', () => {
    // Correct: sd-jwt with vct
    expect(
      zCredentialConfigurationSupportedWithFormats.safeParse({
        format: 'vc+sd-jwt',
        // vct should be required if format is vc+sd-jwt
        vct: 'SD_JWT_VC_example_in_OpenID4VCI',
      })
    ).toStrictEqual({
      data: expect.objectContaining({}),
      success: true,
    })

    const parseResult = parseWithSchema(zCredentialConfigurationSupportedWithFormats, {
      format: 'vc+sd-jwt',
      // vct should be required if format is vc+sd-jwt
      // vct: 'SD_JWT_VC_example_in_OpenID4VCI',
    })

    // Incorrect: sd-jwt without vct. The issues of the format specific schema keep their code.
    expect(parseResult.success).toBe(false)
    expect(parseResult.success ? undefined : parseResult.issues[0].context).toMatchObject({
      branches: expect.arrayContaining([
        [
          {
            severity: 'error',
            code: 'missing_value',
            // FIXME(vc+sd-jwt): fix expected to be 'string' when dropping support for legacy vc+sd-jwt format.
            context: { expected: 'object' },
            path: ['credential_definition'],
            message: 'expected object, received undefined',
          },
        ],
        [expect.objectContaining({ code: 'missing_value', path: ['vct'] })],
      ]),
    })

    // Correct: mso mdoc with doctype
    expect(
      zCredentialConfigurationSupportedWithFormats.safeParse({
        format: 'mso_mdoc',
        // doctype should be required if format is mso_mdoc
        doctype: 'org.iso.18013.5.1.mDL',
      })
    ).toStrictEqual({
      data: expect.objectContaining({}),
      success: true,
    })

    // Incorrect: mso mdoc without doctype
    const parseResultMdoc = zCredentialConfigurationSupportedWithFormats.safeParse(
      {
        format: 'mso_mdoc',
        // doctype should be required if format is mso_mdoc
        // doctype: 'org.iso.18013.5.1.mDL',
      },
      { error: zodErrorMap }
    )
    expect(parseResultMdoc.success).toEqual(false)
    expect(parseResultMdoc.error?.issues[0]).toMatchObject({
      code: 'invalid_union',
      message: 'Invalid input',
      path: [],
    })

    expect((parseResultMdoc.error?.issues[0] as $ZodIssueInvalidUnion | undefined)?.errors[0]).toMatchObject([
      {
        code: 'invalid_type',
        expected: 'string',
        path: ['doctype'],
        message: 'expected string, received undefined',
      },
    ])
  })

  test('parse draft 13 credential issuer metadata', () => {
    const parseResult = zCredentialIssuerMetadata.safeParse(paradymDraft13.credentialIssuerMetadata)
    expect(parseResult).toStrictEqual({
      data: paradymDraft13ParsedCredentialIssuerMetadata,
      success: true,
    })
  })

  test('parse draft 11 credential issuer metadata', () => {
    const credentials_supported = [
      {
        format: 'vc+sd-jwt',
        vct: 'vct-test-no-id-should-be-removed',
      },
      {
        id: 'sd-jwt',
        format: 'vc+sd-jwt',
        vct: 'vct-test-id',
        display: [
          {
            name: 'hello',
            logo: {
              // should become ur
              url: 'https://logo.com',
            },
            // Should be removed (as now uri is required)
            background_image: {},
          },
        ],
      },
      {
        id: 'w3c-jwt-vc-json',
        format: 'jwt_vc_json',
        types: ['one'],
        extra_property: 'should_stay',
        credentialSubject: {
          name: {
            mandatory: true,
          },
        },
      },
      {
        id: 'w3c-jwt-vc-json-ld',
        format: 'jwt_vc_json-ld',
        types: ['one'],
        '@context': ['two'],
        credentialSubject: {
          name: {
            mandatory: true,
          },
        },
      },
      {
        id: 'w3c-ldp-vc',
        format: 'ldp_vc',
        types: ['one'],
        '@context': ['two'],
        credentialSubject: {
          name: {
            mandatory: true,
          },
        },
        cryptographic_suites_supported: ['EdDSA', 'ES256'],
      },
      {
        id: 'mso-mdoc',
        format: 'mso_mdoc',
        doctype: 'some.doc.type',
        cryptographic_suites_supported: ['EdDSA', 'ES256'],
      },
    ]

    const credential_configurations_supported = {
      'sd-jwt': {
        format: 'dc+sd-jwt',
        vct: 'vct-test-id',
        credential_metadata: {
          display: [
            {
              name: 'hello',
              logo: {
                uri: 'https://logo.com',
              },
            },
          ],
        },
      },
      'w3c-jwt-vc-json': {
        format: 'jwt_vc_json',
        extra_property: 'should_stay',
        credential_definition: {
          type: ['one'],
          credentialSubject: {
            name: {
              mandatory: true,
            },
          },
        },
      },
      'w3c-jwt-vc-json-ld': {
        format: 'jwt_vc_json-ld',
        credential_definition: {
          type: ['one'],
          '@context': ['two'],
          credentialSubject: {
            name: {
              mandatory: true,
            },
          },
        },
      },
      'w3c-ldp-vc': {
        format: 'ldp_vc',
        credential_definition: {
          type: ['one'],
          '@context': ['two'],
          credentialSubject: {
            name: {
              mandatory: true,
            },
          },
        },
        credential_signing_alg_values_supported: ['EdDSA', 'ES256'],
      },
      'mso-mdoc': {
        format: 'mso_mdoc',
        doctype: 'some.doc.type',
        // For mso_mdoc, JOSE algorithms are transformed to COSE numbers
        // EdDSA -> -19 (Ed25519), ES256 -> -9 (ESP256)
        credential_signing_alg_values_supported: [-19, -9],
      },
    }

    const parseResult = zCredentialIssuerMetadataDraft11ToV1.safeParse({
      credential_endpoint: 'https://credential-issuer.com/credential',
      credential_issuer: 'https://credential-issuer.com',
      credentials_supported,
      authorization_server: 'https://test.auth.com',
    })
    expect(parseResult).toStrictEqual({
      data: {
        credential_endpoint: 'https://credential-issuer.com/credential',
        credential_issuer: 'https://credential-issuer.com',
        credential_configurations_supported,
        authorization_servers: ['https://test.auth.com'],
      },
      success: true,
    })
  })

  test('parses credential request encryption metadata', () => {
    const credentialRequestEncryption = {
      jwks: {
        custom: 'preserved',
        keys: [{ ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' }],
      },
      enc_values_supported: ['A128GCM'],
      encryption_required: false,
    }
    const metadata = {
      credential_issuer: 'https://credential-issuer.com',
      credential_endpoint: 'https://credential-issuer.com/credential',
      credential_configurations_supported: {},
      credential_request_encryption: credentialRequestEncryption,
    }

    expect(zCredentialIssuerMetadata.safeParse(metadata)).toMatchObject({
      success: true,
      data: { credential_request_encryption: credentialRequestEncryption },
    })
    expect(zCredentialIssuerMetadataWithDraftVersion.safeParse(metadata)).toMatchObject({
      success: true,
      data: { originalDraftVersion: Openid4vciVersion.V1 },
    })
  })

  test('credential request encryption takes precedence over Draft 15 indicators', () => {
    const metadata = {
      credential_issuer: 'https://credential-issuer.com',
      credential_endpoint: 'https://credential-issuer.com/credential',
      credential_configurations_supported: {
        pid: {
          format: 'dc+sd-jwt',
          vct: 'https://credential-issuer.com/pid',
        },
      },
    }

    expect(zCredentialIssuerMetadataWithDraftVersion.safeParse(metadata)).toMatchObject({
      success: true,
      data: { originalDraftVersion: Openid4vciVersion.Draft15 },
    })

    expect(
      zCredentialIssuerMetadataWithDraftVersion.safeParse({
        ...metadata,
        credential_request_encryption: {
          jwks: {
            keys: [{ ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' }],
          },
          enc_values_supported: ['A128GCM'],
          encryption_required: false,
        },
      })
    ).toMatchObject({
      success: true,
      data: { originalDraftVersion: Openid4vciVersion.V1 },
    })
  })

  test('does not parse credential request encryption metadata as Draft 11', () => {
    expect(
      zCredentialIssuerMetadataDraft11ToV1.safeParse({
        credential_endpoint: 'https://credential-issuer.com/credential',
        credential_issuer: 'https://credential-issuer.com',
        credentials_supported: [],
        credential_request_encryption: {
          jwks: {
            keys: [{ ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' }],
          },
          enc_values_supported: ['A128GCM'],
          encryption_required: false,
        },
      }).success
    ).toBe(false)
  })

  test.each([
    ['missing jwks', { enc_values_supported: ['A128GCM'], encryption_required: false }],
    ['empty keys', { jwks: { keys: [] }, enc_values_supported: ['A128GCM'], encryption_required: false }],
    [
      'a key with alg none',
      {
        jwks: { keys: [{ ...ecPublicJwk, kid: 'request-key', alg: 'none' }] },
        enc_values_supported: ['A128GCM'],
        encryption_required: false,
      },
    ],
    [
      'a key with empty alg',
      {
        jwks: { keys: [{ ...ecPublicJwk, kid: 'request-key', alg: '' }] },
        enc_values_supported: ['A128GCM'],
        encryption_required: false,
      },
    ],
    [
      'a key without kid',
      {
        jwks: { keys: [{ ...ecPublicJwk, alg: 'ECDH-ES' }] },
        enc_values_supported: ['A128GCM'],
        encryption_required: false,
      },
    ],
    [
      'a key without alg',
      {
        jwks: { keys: [{ ...ecPublicJwk, kid: 'request-key' }] },
        enc_values_supported: ['A128GCM'],
        encryption_required: false,
      },
    ],
    [
      'duplicate kid values',
      {
        jwks: {
          keys: [
            { ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' },
            { ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' },
          ],
        },
        enc_values_supported: ['A128GCM'],
        encryption_required: false,
      },
    ],
    [
      'empty enc_values_supported',
      {
        jwks: { keys: [{ ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' }] },
        enc_values_supported: [],
        encryption_required: false,
      },
    ],
    [
      'missing encryption_required',
      { jwks: { keys: [{ ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' }] }, enc_values_supported: ['A128GCM'] },
    ],
  ])('rejects invalid credential request encryption metadata: %s', (_description, credentialRequestEncryption) => {
    expect(
      zCredentialIssuerMetadata.safeParse({
        credential_issuer: 'https://credential-issuer.com',
        credential_endpoint: 'https://credential-issuer.com/credential',
        credential_configurations_supported: {},
        credential_request_encryption: credentialRequestEncryption,
      }).success
    ).toBe(false)
  })

  // OpenID4VCI 1.0 Section 12.2.4: every key in credential_request_encryption.jwks MUST have a unique kid
  test('rejects a duplicate kid in credential request encryption metadata as invalid_value at the second kid', () => {
    expect(
      parseWithSchema(zCredentialIssuerMetadataDraft14Draft15V1, {
        credential_issuer: 'https://credential-issuer.com',
        credential_endpoint: 'https://credential-issuer.com/credential',
        credential_configurations_supported: {},
        credential_request_encryption: {
          jwks: {
            keys: [
              { ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' },
              { ...ecPublicJwk, kid: 'request-key', alg: 'ECDH-ES' },
            ],
          },
          enc_values_supported: ['A128GCM'],
          encryption_required: false,
        },
      })
    ).toMatchObject({
      success: false,
      issues: [
        {
          code: 'invalid_value',
          path: ['credential_request_encryption', 'jwks', 'keys', 1, 'kid'],
          message: "Duplicate JWK kid 'request-key'",
        },
      ],
    })
  })

  // OpenID4VCI 1.0 Section 12.2.4: batch_size is an integer that MUST be 2 or greater
  test.each([1, 0.5, 2.5])('rejects a batch_size of %s', (batchSize) => {
    const result = parseWithSchema(zCredentialIssuerMetadataDraft14Draft15V1, {
      credential_issuer: 'https://credential-issuer.com',
      credential_endpoint: 'https://credential-issuer.com/credential',
      credential_configurations_supported: {},
      batch_credential_issuance: { batch_size: batchSize },
    })

    expect(result.success).toBe(false)
    expect(result.success ? undefined : result.issues[0].path).toEqual(['batch_credential_issuance', 'batch_size'])
  })

  // The draft 11 id is the key of the credential configuration, so only an empty id can be missing
  test('rejects a credential configuration without id in draft 11 metadata as missing_value', () => {
    expect(
      parseWithSchema(zCredentialIssuerMetadataWithDraft11, {
        credential_issuer: 'https://credential-issuer.com',
        credential_endpoint: 'https://credential-issuer.com/credential',
        credential_configurations_supported: { '': { format: 'vc+sd-jwt', vct: 'some-vct' } },
      })
    ).toMatchObject({
      success: false,
      issues: [{ code: 'missing_value', path: ['credentials_supported', 0, 'id'], context: { expected: 'string' } }],
    })
  })

  test('copies logo and background_image uri to url in draft 11 credentials_supported', () => {
    const result = parseWithSchema(zCredentialIssuerMetadataWithDraft11, {
      credential_issuer: 'https://credential-issuer.com',
      credential_endpoint: 'https://credential-issuer.com/credential',
      credential_configurations_supported: {
        'some-id': {
          format: 'jwt_vc_json',
          credential_definition: { type: ['VerifiableCredential'] },
          credential_metadata: {
            display: [
              {
                name: 'Credential',
                logo: { uri: 'https://credential-issuer.com/logo.png', alt_text: 'Logo' },
                background_image: { uri: 'https://credential-issuer.com/background.png' },
              },
            ],
          },
        },
      },
    })

    expect(result.success).toBe(true)
    expect(result.success && result.data.credentials_supported[0].display).toEqual([
      {
        name: 'Credential',
        logo: { url: 'https://credential-issuer.com/logo.png', alt_text: 'Logo' },
        background_image: { url: 'https://credential-issuer.com/background.png' },
      },
    ])
  })

  describe('images without a uri (OpenID4VCI 1.0 Section 12.2.4)', () => {
    const issuer = {
      credential_issuer: 'https://credential-issuer.com',
      credential_endpoint: 'https://credential-issuer.com/credential',
    }
    const uri = 'https://credential-issuer.com/image.png'
    const w3cConfiguration = { format: 'jwt_vc_json', credential_definition: { type: ['VerifiableCredential'] } }
    const jsonLdCredentialDefinition = { type: ['VerifiableCredential'], '@context': ['context'] }
    const mdoc = { format: 'mso_mdoc', doctype: 'doctype' }
    const configurations: [string, (display: unknown) => object][] = [
      ['dc+sd-jwt', (display) => ({ format: 'dc+sd-jwt', vct: 'vct', credential_metadata: { display } })],
      ['mso_mdoc', (display) => ({ ...mdoc, credential_metadata: { display } })],
      ['jwt_vc_json', (display) => ({ ...w3cConfiguration, credential_metadata: { display } })],
      ['unknown', (display) => ({ format: 'unknown', credential_metadata: { display } })],
      // Up until draft 15 `display` was a top-level property
      ['draft 15 dc+sd-jwt', (display) => ({ format: 'dc+sd-jwt', vct: 'vct', display })],
      ['draft 15 mso_mdoc', (display) => ({ ...mdoc, credential_signing_alg_values_supported: ['ES256'], display })],
      ['draft 15 jwt_vc_json', (display) => ({ ...w3cConfiguration, display })],
      ['draft 15 unknown', (display) => ({ format: 'unknown', display })],
    ]

    const displayWithoutUri = [
      { name: 'Credential', custom: 'value', logo: { alt_text: 'Logo' }, background_image: {} },
      { name: 'Credential', logo: { uri, alt_text: 'Logo', custom: 'value' }, background_image: { uri } },
    ]
    const displayWithUri = [{ name: 'Credential', custom: 'value' }, displayWithoutUri[1]]

    test('requires the uri in the output types', () => {
      type Metadata = z.infer<typeof zCredentialIssuerMetadataDraft14Draft15V1>
      type IssuerDisplay = NonNullable<Metadata['display']>[number]
      type CredentialMetadata = Metadata['credential_configurations_supported'][string]['credential_metadata']
      type CredentialDisplay = NonNullable<NonNullable<CredentialMetadata>['display']>[number]

      expectTypeOf<NonNullable<IssuerDisplay['logo']>['uri']>().toEqualTypeOf<string>()
      expectTypeOf<NonNullable<CredentialDisplay['logo']>['uri']>().toEqualTypeOf<string>()
      expectTypeOf<NonNullable<CredentialDisplay['background_image']>['uri']>().toEqualTypeOf<string>()
      // Additional properties are still allowed
      expectTypeOf<{ name: string; custom: string }>().toExtend<CredentialDisplay>()
      expectTypeOf<CredentialDisplay['custom']>().toEqualTypeOf<unknown>()
    })

    test('removes the logo of the issuer', () => {
      expect(
        parseWithSchema(zCredentialIssuerMetadata, {
          ...issuer,
          display: [
            { name: 'Issuer', logo: { alt_text: 'Logo' } },
            { name: 'Issuer', logo: { uri, alt_text: 'Logo' } },
          ],
          credential_configurations_supported: {},
        })
      ).toStrictEqual({
        success: true,
        data: {
          ...issuer,
          display: [{ name: 'Issuer' }, { name: 'Issuer', logo: { uri, alt_text: 'Logo' } }],
          credential_configurations_supported: {},
        },
      })
    })

    test.each(configurations)('removes the images of a %s credential', (_, configuration) => {
      const metadata = { ...issuer, credential_configurations_supported: { id: configuration(displayWithoutUri) } }
      const expected = { ...issuer, credential_configurations_supported: { id: configuration(displayWithUri) } }

      expect(parseWithSchema(zCredentialIssuerMetadata, metadata)).toStrictEqual({ success: true, data: expected })
      expect(
        parseWithSchema(zCredentialConfigurationSupportedWithFormats, metadata.credential_configurations_supported.id)
      ).toStrictEqual({ success: true, data: expected.credential_configurations_supported.id })
    })

    test.each(['http://credential-issuer.com/image.png', '', null])('rejects the invalid uri %j', (invalidUri) => {
      const metadata = { ...issuer, credential_configurations_supported: {} }
      expect(
        zCredentialIssuerMetadata.safeParse({ ...metadata, display: [{ logo: { uri: invalidUri } }] }).success
      ).toBe(false)

      for (const image of ['logo', 'background_image']) {
        expect(
          zCredentialIssuerMetadata.safeParse({
            ...issuer,
            credential_configurations_supported: {
              id: {
                format: 'dc+sd-jwt',
                vct: 'vct',
                credential_metadata: { display: [{ name: 'Credential', [image]: { uri: invalidUri } }] },
              },
            },
          }).success
        ).toBe(false)
      }
    })

    test('uses the url of a draft 11 issuer logo as uri', () => {
      const result = parseWithSchema(zCredentialIssuerMetadata, {
        ...issuer,
        display: [
          { name: 'Issuer', logo: { url: uri, alt_text: 'Logo' } },
          { name: 'Issuer', logo: { url: 'http://credential-issuer.com/image.png' } },
          { name: 'Issuer', logo: { alt_text: 'Logo' } },
          { name: 'Issuer' },
        ],
        credentials_supported: [],
      })

      expect(result.success && result.data.display).toStrictEqual([
        { name: 'Issuer', logo: { uri, url: uri, alt_text: 'Logo' } },
        { name: 'Issuer' },
        { name: 'Issuer' },
        { name: 'Issuer' },
      ])
    })

    test.each([
      w3cConfiguration,
      { format: 'jwt_vc_json-ld', credential_definition: jsonLdCredentialDefinition },
      { format: 'ldp_vc', credential_definition: jsonLdCredentialDefinition },
      { format: 'dc+sd-jwt', vct: 'vct' },
    ])('keeps only the images with a uri when converting $format to draft 11', (configuration) => {
      const result = parseWithSchema(zCredentialIssuerMetadataWithDraft11, {
        ...issuer,
        credential_configurations_supported: {
          id: { ...configuration, credential_metadata: { display: displayWithoutUri } },
        },
      })

      expect(result.success && result.data.credentials_supported[0].display).toStrictEqual([
        { name: 'Credential', custom: 'value' },
        {
          name: 'Credential',
          logo: { url: uri, alt_text: 'Logo', custom: 'value' },
          background_image: { url: uri },
        },
      ])
    })
  })
})
