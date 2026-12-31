import { preAuthorizedCodeGrantIdentifier } from '@openid4vc/oauth2'
import { addSecondsToDate } from '@openid4vc/utils'
import { CommonMediaTypes } from '@owf/identity-common'
import { type JwsSigner, signJwt } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { callbacks, getSignJwsCallback, testAttester } from '../../../oauth2/src/__tests__/util.mjs'
import { parseCredentialRequestPayload } from '../credential-request/parse-credential-request-payload.js'
import { createCredentialRequestJwtProof } from '../formats/proof-type/jwt/jwt-proof-type.js'
import { createKeyAttestationJwt } from '../key-attestation/key-attestation.js'
import type { IssuerMetadataResult } from '../metadata/fetch-issuer-metadata.js'
import { Openid4vciIssuer } from '../Openid4vciIssuer.js'
import { Openid4vciVersion } from '../version.js'

const credentialRequestProofJwk = {
  kty: 'EC',
  d: 'ihMFBAANWoQDlKa-heCamTFADIUUS3H9vv7ednax498',
  crv: 'P-256',
  x: 'So52pS_IAc-AyzdX8LMBMxx9Zm2sPPOTMvXDrvZF53I',
  y: 'LZ2D24wpGdrM4Ex71SU9uFobvHTLmwXza4uhFp9Bpg8',
}
const { d, ...credentialRequestProofJwkPublic } = credentialRequestProofJwk

const issuer = new Openid4vciIssuer({
  callbacks: {
    ...callbacks,
    signJws: getSignJwsCallback([]),
  },
})

const credentialIssuerMetadata = issuer.createCredentialIssuerMetadata({
  credential_issuer: 'https://credential-issuer.com',
  credential_configurations_supported: {
    pidSdJwt: {
      format: 'vc+sd-jwt',
      vct: 'https://sd-jwt.com',
      proof_types_supported: {
        jwt: {
          proof_signing_alg_values_supported: ['ES256'],
        },
      },
      credential_signing_alg_values_supported: ['ES256'],
      cryptographic_binding_methods_supported: ['jwk'],
      scope: 'PidSdJwt',
      display: [
        {
          name: 'PID SD JWT',
          background_color: '#FFFFFF',
          background_image: {
            uri: 'https://background-image.com',
          },
          description: 'PID SD JWT Credential',
          locale: 'en-US',
          logo: {
            uri: 'https://logo.com/logo.png',
            alt_text: 'logo of logo',
          },
          text_color: '#GGGGGG',
        },
      ],
    },
  },
  credential_endpoint: 'https://credential-issuer.com/credential',
  authorization_servers: ['https://one.com'],
  batch_credential_issuance: {
    batch_size: 10,
  },
  display: [
    {
      name: 'Openid4vciIssuer',
      locale: 'nl-NL',
      logo: {
        alt_text: 'some-log',
        uri: 'https://some-logo.com',
      },
    },
  ],
})

const issuerMetadata = {
  credentialIssuer: credentialIssuerMetadata,
  authorizationServers: [
    {
      issuer: 'https://one.com',
      token_endpoint: 'https://one.com/token',
    },
  ],
  originalDraftVersion: Openid4vciVersion.Draft11,
  knownCredentialConfigurations: {},
} as const satisfies IssuerMetadataResult

describe('Openid4vciIssuer', () => {
  test('parseCredentialRequestPayload keeps unknown_credential_configuration for an unknown credential_configuration_id', async () => {
    await expect(
      issuer.parseCredentialRequest({
        issuerMetadata: { ...issuerMetadata, originalDraftVersion: Openid4vciVersion.Draft15 },
        credentialRequest: {
          credential_configuration_id: 'not-offered',
          proof: { proof_type: 'jwt', jwt: 'ey.ey.S' },
        },
        contentType: CommonMediaTypes.Json,
      })
    ).rejects.toMatchObject(
      expect.objectContaining({
        status: 400,
        errorResponse: expect.objectContaining({ error: 'unknown_credential_configuration' }),
      })
    )
  })

  test('parseNotificationRequest returns the validated notification request', () => {
    expect(
      issuer.parseNotificationRequest({
        notificationRequest: {
          notification_id: '3b926f09-d603-4e8b-a75d-eaa8965f0fe3',
          event: 'credential_accepted',
          event_description: 'Credential stored',
        },
      })
    ).toEqual({
      notificationRequest: {
        notification_id: '3b926f09-d603-4e8b-a75d-eaa8965f0fe3',
        event: 'credential_accepted',
        event_description: 'Credential stored',
      },
    })
  })

  test('parseNotificationRequest throws invalid_notification_request for an invalid request', () => {
    expect(() =>
      issuer.parseNotificationRequest({
        notificationRequest: {
          notification_id: '3b926f09-d603-4e8b-a75d-eaa8965f0fe3',
          event: 'credential_unknown',
        },
      })
    ).toThrow(
      expect.objectContaining({
        status: 400,
        errorResponse: {
          error: 'invalid_notification_request',
          error_description: 'Error validating notification request',
          owf_validation_issues: [{ code: 'invalid_value', path: ['event'] }],
        },
      })
    )
  })

  test.each([
    // The keys of `proofs` are up to the client, besides the known proof types
    ['a proof type', { credential_configuration_id: 'pid', proofs: { chosenKey: 'secret' } }, ['proofs']],
    ['a known proof type', { credential_configuration_id: 'pid', proofs: { jwt: ['secret'] } }, ['proofs', 'jwt', 0]],
    // The format specific parameters are parsed in a transform of the schema
    ['a format parameter', { format: 'mso_mdoc', doctype: { chosenKey: 'secret' } }, ['doctype']],
  ])(
    'parseCredentialRequest sends the issues of %s without keys and values of the request',
    async (_, credentialRequest, path) => {
      const error = await issuer
        .parseCredentialRequest({ issuerMetadata, credentialRequest, contentType: CommonMediaTypes.Json })
        .catch((error) => error)

      expect(error.errorResponse).toMatchObject({
        error: 'invalid_credential_request',
        error_description: 'Error validating credential request',
      })
      const response = JSON.stringify(error.errorResponse)
      expect(response).toContain(`"path":${JSON.stringify(path)}`)
      expect(response).not.toContain('chosenKey')
      expect(response).not.toContain('secret')
    }
  )

  test('parseDeferredCredentialRequest sends the issues without keys and values of the request', async () => {
    const error = await issuer
      .parseDeferredCredentialRequest({
        issuerMetadata,
        deferredCredentialRequest: { transaction_id: { chosenKey: 'secret' } },
        contentType: CommonMediaTypes.Json,
      })
      .catch((error) => error)

    expect(error.errorResponse).toEqual({
      error: 'invalid_credential_request',
      error_description: 'Error validating credential request',
      owf_validation_issues: [{ code: 'invalid_type', path: ['transaction_id'] }],
    })
  })

  test('create issuer metadata, create a credential offer, parse a credential request with jwt proof, create a credential response', async () => {
    const credentialOffer = await issuer.createCredentialOffer({
      credentialConfigurationIds: ['pidSdJwt'],
      grants: {
        [preAuthorizedCodeGrantIdentifier]: {
          'pre-authorized_code': 'qbRsnksAVad5J33Tw231MQDf5nvyiR-xsnvWXfo35NI',
          tx_code: {},
        },
        authorization_code: {},
      },
      issuerMetadata,
    })

    expect(credentialOffer).toStrictEqual({
      credentialOffer:
        'openid-credential-offer://?credential_offer=%7B%22credential_issuer%22%3A%22https%3A%2F%2Fcredential-issuer.com%22%2C%22credential_configuration_ids%22%3A%5B%22pidSdJwt%22%5D%2C%22grants%22%3A%7B%22authorization_code%22%3A%7B%7D%2C%22urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Apre-authorized_code%22%3A%7B%22pre-authorized_code%22%3A%22qbRsnksAVad5J33Tw231MQDf5nvyiR-xsnvWXfo35NI%22%2C%22tx_code%22%3A%7B%7D%2C%22user_pin_required%22%3Atrue%7D%7D%2C%22credentials%22%3A%5B%22pidSdJwt%22%5D%7D',
      credentialOfferObject: {
        credential_configuration_ids: ['pidSdJwt'],
        credentials: ['pidSdJwt'],
        credential_issuer: 'https://credential-issuer.com',
        grants: {
          authorization_code: {},
          'urn:ietf:params:oauth:grant-type:pre-authorized_code': {
            'pre-authorized_code': 'qbRsnksAVad5J33Tw231MQDf5nvyiR-xsnvWXfo35NI',
            user_pin_required: true,
            tx_code: {},
          },
        },
      },
    })

    const keyAttestationJwt = await createKeyAttestationJwt({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([]),
      },
      attestedKeys: [credentialRequestProofJwkPublic],
      expiresAt: addSecondsToDate(new Date(), 500),
      use: 'proof_type.jwt',
      keyStorage: ['iso_18045_high'],
      userAuthentication: ['iso_18045_high'],
      signer: testAttester.signer,
      nonce: 'some-nonce',
    })

    const credentialRequestJwt = await createCredentialRequestJwtProof({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([credentialRequestProofJwk]),
      },
      keyAttestationJwt,
      credentialIssuer: credentialIssuerMetadata.credential_issuer,
      signer: {
        method: 'jwk',
        alg: 'ES256',
        publicJwk: credentialRequestProofJwkPublic,
      },
      nonce: 'some-nonce',
    })

    const parsedCredentialRequest = parseCredentialRequestPayload({
      issuerMetadata: {
        authorizationServers: [],
        credentialIssuer: credentialIssuerMetadata,
        originalDraftVersion: Openid4vciVersion.Draft14,
        knownCredentialConfigurations: {},
      },
      credentialRequest: {
        format: 'vc+sd-jwt',
        vct: 'https://sd-jwt.com',
        proof: {
          proof_type: 'jwt',
          jwt: credentialRequestJwt,
        },
      },
    })

    expect(parsedCredentialRequest).toEqual({
      credentialRequest: {
        format: 'vc+sd-jwt',
        proof: {
          jwt: credentialRequestJwt,
          proof_type: 'jwt',
        },
        vct: 'https://sd-jwt.com',
      },
      format: {
        format: 'vc+sd-jwt',
        vct: 'https://sd-jwt.com',
      },
      proofs: {
        jwt: [credentialRequestJwt],
      },
    })

    const verifyResult = await issuer.verifyCredentialRequestJwtProof({
      credentialConfiguration: {},
      expectedNonce: 'some-nonce',
      issuerMetadata,
      jwt: parsedCredentialRequest.proofs?.jwt?.[0] as string,
    })
    expect(verifyResult).toEqual({
      signer: {
        method: 'jwk',
        alg: 'ES256',
        publicJwk: credentialRequestProofJwkPublic,
      },
      header: {
        alg: 'ES256',
        jwk: credentialRequestProofJwkPublic,
        typ: 'openid4vci-proof+jwt',
        key_attestation: keyAttestationJwt,
      },
      payload: {
        aud: 'https://credential-issuer.com',
        iat: expect.any(Number),
        nonce: 'some-nonce',
      },
      keyAttestation: {
        header: {
          alg: 'ES256',
          kid: testAttester.signer.kid,
          typ: 'key-attestation+jwt',
        },
        payload: {
          attested_keys: [credentialRequestProofJwkPublic],
          exp: expect.any(Number),
          iat: expect.any(Number),
          key_storage: ['iso_18045_high'],
          nonce: 'some-nonce',
          user_authentication: ['iso_18045_high'],
        },
        signer: { ...testAttester.signer, publicJwk: testAttester.publicJwk },
      },
    })

    // Key attestation meets the requirements from the issuer metadata
    await expect(
      issuer.verifyCredentialRequestJwtProof({
        credentialConfiguration: {},
        expectedNonce: 'some-nonce',
        issuerMetadata,
        jwt: credentialRequestJwt,
        keyAttestationsRequired: { key_storage: ['iso_18045_high'], user_authentication: ['iso_18045_high'] },
      })
    ).resolves.toBeDefined()

    // Key attestation does not meet the requirements from the issuer metadata
    await expect(
      issuer.verifyCredentialRequestJwtProof({
        credentialConfiguration: {},
        expectedNonce: 'some-nonce',
        issuerMetadata,
        jwt: credentialRequestJwt,
        keyAttestationsRequired: { key_storage: ['iso_18045_moderate'] },
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: 'invalid_proof',
        error_description:
          "Key attestation 'key_storage' values 'iso_18045_high' do not match any of the values accepted by the credential issuer: 'iso_18045_moderate'",
      },
    })

    // Key attestation is required, but the proof does not contain one
    const credentialRequestJwtWithoutKeyAttestation = await createCredentialRequestJwtProof({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([credentialRequestProofJwk]),
      },
      credentialIssuer: credentialIssuerMetadata.credential_issuer,
      signer: {
        method: 'jwk',
        alg: 'ES256',
        publicJwk: credentialRequestProofJwkPublic,
      },
      nonce: 'some-nonce',
    })
    await expect(
      issuer.verifyCredentialRequestJwtProof({
        expectedNonce: 'some-nonce',
        issuerMetadata,
        jwt: credentialRequestJwtWithoutKeyAttestation,
        credentialConfiguration: { cryptographic_binding_methods_supported: ['did:key'] },
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: 'invalid_proof',
        error_description:
          "Proof key binding method 'jwk' is not supported for the credential configuration. Supported binding methods are did:key",
      },
    })

    await expect(
      issuer.verifyCredentialRequestJwtProof({
        credentialConfiguration: {},
        expectedNonce: 'some-nonce',
        issuerMetadata,
        jwt: credentialRequestJwtWithoutKeyAttestation,
        keyAttestationsRequired: {},
      })
    ).rejects.toMatchObject({
      errorResponse: {
        error: 'invalid_proof',
        error_description:
          'A key attestation is required by the credential issuer, but no key attestation was provided',
      },
    })

    // The requirements are also verified for the attestation proof type
    const attestationProof = await createKeyAttestationJwt({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([]),
      },
      attestedKeys: [credentialRequestProofJwkPublic],
      use: 'proof_type.attestation',
      keyStorage: ['iso_18045_basic'],
      signer: testAttester.signer,
      nonce: 'some-nonce',
    })
    await expect(
      issuer.verifyCredentialRequestAttestationProof({
        credentialConfiguration: {},
        expectedNonce: 'some-nonce',
        issuerMetadata,
        keyAttestationJwt: attestationProof,
        keyAttestationsRequired: { key_storage: ['iso_18045_basic'] },
      })
    ).resolves.toBeDefined()
    await expect(
      issuer.verifyCredentialRequestAttestationProof({
        credentialConfiguration: {},
        expectedNonce: 'some-nonce',
        issuerMetadata,
        keyAttestationJwt: attestationProof,
        keyAttestationsRequired: { key_storage: ['iso_18045_high'] },
      })
    ).rejects.toMatchObject({ errorResponse: { error: 'invalid_proof' } })

    const { credentialResponse } = await issuer.createCredentialResponse({
      cNonce: 'some-new-nonce',
      cNonceExpiresInSeconds: 500,
      credential: 'the-credential',
      credentialRequest: parsedCredentialRequest,
    })

    expect(credentialResponse).toEqual({
      c_nonce: 'some-new-nonce',
      c_nonce_expires_in: 500,
      credential: 'the-credential',
      format: 'vc+sd-jwt',
    })
  })

  describe('verifyCredentialRequestJwtProof typ', () => {
    const jwkSigner = { method: 'jwk', alg: 'ES256', publicJwk: credentialRequestProofJwkPublic } as const

    // A jwt proof as `createCredentialRequestJwtProof` creates it, but with the given header
    const signJwtProof = async ({
      header,
      signer = jwkSigner,
      clientId,
    }: {
      header: Record<string, unknown>
      signer?: JwsSigner
      clientId?: string
    }) => {
      const { jwt } = await signJwt({
        header,
        payload: {
          aud: credentialIssuerMetadata.credential_issuer,
          iat: Math.floor(Date.now() / 1000),
          nonce: 'some-nonce',
          iss: clientId,
        },
        signer,
        signJwsCallback: getSignJwsCallback([credentialRequestProofJwk]),
      })

      return jwt
    }

    test.each(['application/openid4vci-proof+jwt', 'OpenID4VCI-Proof+JWT'])(
      'verifies a jwt proof whose typ is %s',
      async (typ) => {
        const { header } = await issuer.verifyCredentialRequestJwtProof({
          credentialConfiguration: {},
          expectedNonce: 'some-nonce',
          issuerMetadata,
          jwt: await signJwtProof({ header: { typ, jwk: credentialRequestProofJwkPublic } }),
        })

        expect(header.typ).toEqual(typ)
      }
    )

    test.each(['openid4vci-proof+jwt', 'application/openid4vci-proof+jwt', 'OpenID4VCI-Proof+JWT'])(
      'verifies a jwt proof whose typ is %s with a did in kid that is not the iss, as the iss is the client id',
      async (typ) => {
        const encodedJwk = Buffer.from(JSON.stringify(credentialRequestProofJwkPublic)).toString('base64url')
        const didUrl = `did:jwk:${encodedJwk}#0`

        const { signer } = await issuer.verifyCredentialRequestJwtProof({
          credentialConfiguration: {},
          expectedNonce: 'some-nonce',
          issuerMetadata,
          clientId: 'some_client_id',
          jwt: await signJwtProof({
            header: { typ, kid: didUrl },
            signer: { method: 'did', alg: 'ES256', didUrl },
            clientId: 'some_client_id',
          }),
        })

        expect(signer).toEqual({ method: 'did', alg: 'ES256', didUrl, publicJwk: credentialRequestProofJwkPublic })
      }
    )

    test('rejects a jwt whose typ is not openid4vci-proof+jwt as invalid_proof, caused by the typ', async () => {
      const error = await issuer
        .verifyCredentialRequestJwtProof({
          credentialConfiguration: {},
          expectedNonce: 'some-nonce',
          issuerMetadata,
          jwt: await signJwtProof({ header: { typ: 'key-attestation+jwt', jwk: credentialRequestProofJwkPublic } }),
        })
        .catch((e) => e)

      expect(error.errorResponse).toEqual({
        error: 'invalid_proof',
        error_description: 'Invalid JWS protected header\n  - typ: typ must be openid4vci-proof+jwt (invalid_typ)',
      })
    })

    test('rejects a jwt proof with another nonce as invalid_proof, saying which claim failed', async () => {
      const error = await issuer
        .verifyCredentialRequestJwtProof({
          credentialConfiguration: {},
          expectedNonce: 'other-nonce',
          issuerMetadata,
          jwt: await signJwtProof({ header: { typ: 'openid4vci-proof+jwt', jwk: credentialRequestProofJwkPublic } }),
        })
        .catch((e) => e)

      expect(error.errorResponse).toMatchObject({
        error: 'invalid_proof',
        error_description: expect.stringContaining('(claim_value_mismatch)'),
      })
      expect(error.errorResponse.error_description).toContain('nonce')
    })
  })

  describe('verifyCredentialRequestJwtProof allowedSkewInSeconds', () => {
    const now = new Date('2026-01-01T00:00:00Z')
    const issuerWithoutSkew = new Openid4vciIssuer({
      callbacks: { ...callbacks, signJws: getSignJwsCallback([]) },
      allowedSkewInSeconds: 0,
    })

    const jwtIssuedIn10Seconds = () =>
      createCredentialRequestJwtProof({
        callbacks: { ...callbacks, signJws: getSignJwsCallback([credentialRequestProofJwk]) },
        credentialIssuer: credentialIssuerMetadata.credential_issuer,
        issuedAt: addSecondsToDate(now, 10),
        signer: { method: 'jwk', alg: 'ES256', publicJwk: credentialRequestProofJwkPublic },
        nonce: 'some-nonce',
      })

    test('uses the allowedSkewInSeconds of the issuer', async () => {
      const error = await issuerWithoutSkew
        .verifyCredentialRequestJwtProof({
          credentialConfiguration: {},
          expectedNonce: 'some-nonce',
          issuerMetadata,
          jwt: await jwtIssuedIn10Seconds(),
          now,
        })
        .catch((e) => e)

      expect(error.errorResponse.error).toEqual('invalid_proof')
      expect(error.cause.message).toMatch(/iat: .* \(not_yet_valid\)/)
    })

    test('a per-call allowedSkewInSeconds takes precedence over the one of the issuer', async () => {
      await expect(
        issuerWithoutSkew.verifyCredentialRequestJwtProof({
          credentialConfiguration: {},
          expectedNonce: 'some-nonce',
          issuerMetadata,
          jwt: await jwtIssuedIn10Seconds(),
          now,
          allowedSkewInSeconds: 30,
        })
      ).resolves.toBeDefined()
    })

    test('throws a negative allowedSkewInSeconds as the mistake of the issuer, not as an invalid proof', async () => {
      await expect(
        issuerWithoutSkew.verifyCredentialRequestJwtProof({
          credentialConfiguration: {},
          expectedNonce: 'some-nonce',
          issuerMetadata,
          jwt: await jwtIssuedIn10Seconds(),
          now,
          allowedSkewInSeconds: -1,
        })
      ).rejects.toThrow(
        expect.objectContaining({ name: 'JoseError', issues: [expect.objectContaining({ code: 'invalid_argument' })] })
      )
    })
  })
})
