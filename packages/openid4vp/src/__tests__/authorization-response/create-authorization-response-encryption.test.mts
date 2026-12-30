import type { JweEncryptor } from '@owf/jose'
import { describe, expect, test } from 'vitest'
import { createOpenid4vpAuthorizationResponse } from '../../authorization-response/create-authorization-response.js'

const encJwk = {
  kty: 'EC',
  alg: 'ECDH-ES',
  crv: 'P-256',
  x: 'PHVtfGzwfShN50aP1Vqw9PW2y1Hwe_lvprL2Ev-Kzbg',
  y: 'qCj6yA31O3Sr6FCOGb1SO5XdpfVySG1uk5cMr6zmq9c',
  kid: '5DFw7cUedUNDAjmqUpZFVE66Tx45rg2sRfp3YV4ykLtF',
  use: 'enc',
} as const

// Mirrors what the Credo holder advertises
const serverMetadata = {
  authorization_signing_alg_values_supported: [],
  authorization_encryption_alg_values_supported: ['ECDH-ES'],
  authorization_encryption_enc_values_supported: ['A128GCM', 'A256GCM', 'A128CBC-HS256'],
}

async function createEncryptor(
  clientMetadata: Record<string, unknown>,
  { algorithms = ['ECDH-ES'] }: { algorithms?: string[] } = {}
) {
  let encryptor: JweEncryptor | undefined

  await createOpenid4vpAuthorizationResponse({
    authorizationRequestPayload: {
      response_type: 'vp_token',
      response_mode: 'dc_api.jwt',
      client_id: 'x509_hash:vNyA8UYcjZBBewa_AMzAV3Bs3B1Ql9yH01xQhQVXN7o',
      nonce: 'HVI5aa23NzijX-AMlQ3jDJMMCx8nkdlSdnji44Zq1-c',
      expected_origins: ['https://verify.trinsic.id'],
      client_metadata: { jwks: { keys: [encJwk] }, ...clientMetadata },
    } as any,
    origin: 'https://verify.trinsic.id',
    authorizationResponsePayload: { vp_token: { cred: ['abc'] } },
    jarm: {
      encryption: { nonce: 'response-nonce' },
      serverMetadata: { ...serverMetadata, authorization_encryption_alg_values_supported: algorithms },
    },
    callbacks: {
      encryptJwe: (jweEncryptor: any) => {
        encryptor = jweEncryptor
        return { encryptionJwk: encJwk, jwe: 'jwe' }
      },
      signJws: () => {
        throw new Error('Not implemented')
      },
      fetch,
      getJwks: () => {
        throw new Error('Not implemented')
      },
    } as any,
  })

  return encryptor
}

async function createResponse(clientMetadata: Record<string, unknown>) {
  const encryptor = await createEncryptor(clientMetadata)
  return { alg: encryptor?.alg, enc: encryptor?.enc }
}

describe('createOpenid4vpAuthorizationResponse response encryption metadata', () => {
  test('ignores a leftover legacy alg when the 1.0 enc values are present', async () => {
    // Shape sent by the Trinsic verifier: a 1.0 request that still carries the pre-27
    // `authorization_encrypted_response_alg`, but no longer the matching `_enc`.
    await expect(
      createResponse({
        authorization_encrypted_response_alg: 'ECDH-ES',
        encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
      })
    ).resolves.toEqual({ alg: 'ECDH-ES', enc: 'A128GCM' })
  })

  test('ignores legacy enc we do not support when the 1.0 enc values are present', async () => {
    await expect(
      createResponse({
        authorization_encrypted_response_alg: 'ECDH-ES',
        authorization_encrypted_response_enc: 'A192GCM',
        encrypted_response_enc_values_supported: ['A256GCM'],
      })
    ).resolves.toEqual({ alg: 'ECDH-ES', enc: 'A256GCM' })
  })

  test('still validates legacy metadata when the 1.0 enc values are absent', async () => {
    await expect(
      createResponse({
        authorization_encrypted_response_alg: 'ECDH-ES',
        authorization_encrypted_response_enc: 'A192GCM',
      })
    ).rejects.toThrow('Invalid authorization_encryption_enc')
  })

  test('defaults enc when a pre-27 verifier only sends the legacy alg', async () => {
    await expect(createResponse({ authorization_encrypted_response_alg: 'ECDH-ES' })).resolves.toEqual({
      alg: 'ECDH-ES',
      enc: 'A128GCM',
    })
  })
})

// OpenID4VP 1.1 Section 8.3
describe('createOpenid4vpAuthorizationResponse with HPKE', () => {
  const hpkeJwk = { ...encJwk, alg: 'HPKE-0', kid: 'hpke-key' }

  // The parameters for an enc must be ignored with integrated encryption (OpenID4VP 1.1 Section 5.1)
  test.each([
    ['encrypted_response_enc_values_supported', { encrypted_response_enc_values_supported: ['A192GCM'] }],
    [
      'the legacy parameters',
      { authorization_encrypted_response_alg: 'RSA-OAEP', authorization_encrypted_response_enc: 'A192GCM' },
    ],
  ])('gives the encrypt callback the session_info, and ignores %s', async (_, parameters) => {
    const encryptor = await createEncryptor({ jwks: { keys: [hpkeJwk] }, ...parameters }, { algorithms: ['HPKE-0'] })

    expect(encryptor).toEqual({
      method: 'jwk',
      alg: 'HPKE-0',
      publicJwk: hpkeJwk,
      info: new Uint8Array([
        ...Buffer.from('OpenID4VPDCAPI-si'),
        0xff,
        ...Buffer.from('https://verify.trinsic.id'),
        0xff,
        ...Buffer.from('HVI5aa23NzijX-AMlQ3jDJMMCx8nkdlSdnji44Zq1-c'),
      ]),
    })
  })

  test('uses the first key the wallet supports', async () => {
    const jwks = { keys: [hpkeJwk, encJwk] }

    await expect(createEncryptor({ jwks }, { algorithms: ['ECDH-ES'] })).resolves.toMatchObject({ alg: 'ECDH-ES' })
    await expect(createEncryptor({ jwks }, { algorithms: ['ECDH-ES', 'HPKE-0'] })).resolves.toMatchObject({
      alg: 'HPKE-0',
    })
  })

  test('throws invalid_request for a key with an algorithm the wallet does not support', async () => {
    await expect(createEncryptor({ jwks: { keys: [hpkeJwk] } }, { algorithms: ['ECDH-ES'] })).rejects.toMatchObject({
      errorResponse: { error: 'invalid_request' },
    })
  })

  test('throws invalid_request when only the legacy metadata has the algorithm, and not the key', async () => {
    const { alg, ...jwkWithoutAlg } = hpkeJwk
    const clientMetadata = { jwks: { keys: [jwkWithoutAlg] }, authorization_encrypted_response_alg: alg }

    await expect(createEncryptor(clientMetadata, { algorithms: ['HPKE-0'] })).rejects.toMatchObject({
      errorResponse: { error: 'invalid_request' },
    })
  })
})

describe('createOpenid4vpAuthorizationResponse encrypted response modes', () => {
  test.each(['dc_api.jwt', 'w3c_dc_api.jwt'])('requires jarm options for %s', async (responseMode) => {
    await expect(
      createOpenid4vpAuthorizationResponse({
        authorizationRequestPayload: {
          response_type: 'vp_token',
          response_mode: responseMode,
          client_id: 'x509_hash:vNyA8UYcjZBBewa_AMzAV3Bs3B1Ql9yH01xQhQVXN7o',
          nonce: 'HVI5aa23NzijX-AMlQ3jDJMMCx8nkdlSdnji44Zq1-c',
        } as any,
        origin: 'https://verify.trinsic.id',
        authorizationResponsePayload: { vp_token: { cred: ['abc'] } },
        callbacks: {} as any,
      })
    ).rejects.toThrow(`Missing jarm options for creating Jarm response with response mode '${responseMode}'`)
  })
})
