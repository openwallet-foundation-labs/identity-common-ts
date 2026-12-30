import { Oauth2Error, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { base64url, bytesToString, stringToBytes } from '@owf/identity-common'
import { type DecryptJweCallback, decodeJwtHeader, type EncryptJweCallback } from '@owf/jose'
import { AEAD_AES_128_GCM, CipherSuite, KDF_HKDF_SHA256, KEM_DHKEM_P256_HKDF_SHA256 } from 'hpke'
import { describe, expect, test } from 'vitest'
import { callbacks } from '../../../../oauth2/src/__tests__/util.mjs'
import { createOpenid4vpAuthorizationResponse } from '../../authorization-response/create-authorization-response.js'
import { parseOpenid4vpAuthorizationResponse } from '../../authorization-response/parse-authorization-response.js'

const suite = new CipherSuite(KEM_DHKEM_P256_HKDF_SHA256, KDF_HKDF_SHA256, AEAD_AES_128_GCM)
const keyPair = await suite.GenerateKeyPair()
const publicKeyBytes = await suite.SerializePublicKey(keyPair.publicKey)

const encryptionJwk = {
  kty: 'EC',
  crv: 'P-256',
  x: base64url.encode(publicKeyBytes.slice(1, 33)),
  y: base64url.encode(publicKeyBytes.slice(33)),
  use: 'enc',
  alg: 'HPKE-0',
  kid: 'hpke-key',
}

// draft-ietf-jose-hpke-encrypt-22 Section 5
const encryptJwe: EncryptJweCallback = async ({ alg, publicJwk, info }, data) => {
  const protectedHeader = base64url.encode(stringToBytes(JSON.stringify({ alg, kid: publicJwk.kid })))
  const { encapsulatedSecret, ciphertext } = await suite.Seal(keyPair.publicKey, stringToBytes(data), {
    info,
    aad: stringToBytes(protectedHeader),
  })

  return {
    encryptionJwk: publicJwk,
    jwe: `${protectedHeader}.${base64url.encode(encapsulatedSecret)}..${base64url.encode(ciphertext)}.`,
  }
}

const decryptJwe: DecryptJweCallback = async (jwe, options) => {
  if (!options?.info || !options.jwk) return { decrypted: false }
  const { info, jwk } = options

  const [protectedHeader, encapsulatedSecret, , ciphertext] = jwe.split('.')
  return suite
    .Open(keyPair, base64url.decode(encapsulatedSecret), base64url.decode(ciphertext), {
      info,
      aad: stringToBytes(protectedHeader),
    })
    .then(
      (payload) => ({ decrypted: true, decryptionJwk: jwk, payload: bytesToString(payload) }) as const,
      () => ({ decrypted: false }) as const
    )
}

type Request = Parameters<typeof parseOpenid4vpAuthorizationResponse>[0]['authorizationRequestPayload']

const request = {
  response_type: 'vp_token' as const,
  nonce: 'exc7gBkxjx1rdc9udRrveKvSsJIq80avlXeLHhGwqtA',
  dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }] },
  client_metadata: { jwks: { keys: [encryptionJwk] } },
}

const directPostRequest: Request = {
  ...request,
  client_id: 'x509_san_dns:example.com',
  response_mode: 'direct_post.jwt',
  response_uri: 'https://example.com/response',
}

const dcApiRequest: Request = { ...request, response_mode: 'dc_api.jwt' }
const signedDcApiRequest: Request = {
  ...request,
  client_id: 'x509_san_dns:example.com',
  response_mode: 'dc_api.jwt',
  expected_origins: ['https://example.com'],
}

const createResponse = async (authorizationRequestPayload: Request, origin?: string) => {
  const { jarm } = await createOpenid4vpAuthorizationResponse({
    authorizationRequestPayload,
    origin,
    authorizationResponsePayload: { vp_token: { pid: ['presentation'] } },
    jarm: {
      encryption: { nonce: 'wallet-nonce' },
      serverMetadata: {
        authorization_signing_alg_values_supported: [],
        authorization_encryption_alg_values_supported: ['HPKE-0'],
        authorization_encryption_enc_values_supported: [],
      },
    },
    callbacks: {
      ...callbacks,
      signJws: () => {
        throw new Error('The response is not signed')
      },
      encryptJwe,
    },
  })

  return jarm?.responseJwt as string
}

const parseResponse = (response: string, authorizationRequestPayload: Request, origin?: string) =>
  parseOpenid4vpAuthorizationResponse({
    authorizationResponse: { response },
    authorizationRequestPayload,
    origin,
    callbacks: { ...callbacks, decryptJwe },
  })

const failedToDecrypt = expect.objectContaining({
  name: Oauth2ServerErrorResponseError.name,
  errorResponse: { error: 'invalid_request', error_description: 'Failed to decrypt the JARM authorization response.' },
})

// OpenID4VP 1.1 Section 8.3.1
describe('an authorization response that is encrypted with HPKE', () => {
  test('is decrypted for a direct_post.jwt request', async () => {
    const response = await createResponse(directPostRequest)

    expect(decodeJwtHeader({ jwt: response }).header).toEqual({ alg: 'HPKE-0', kid: 'hpke-key' })
    await expect(parseResponse(response, directPostRequest)).resolves.toMatchObject({
      authorizationResponsePayload: { vp_token: { pid: ['presentation'] } },
      jarm: { type: 'Encrypted', decryptionJwk: encryptionJwk, jarmHeader: { alg: 'HPKE-0', kid: 'hpke-key' } },
    })
  })

  test.each([
    ['an unsigned', dcApiRequest],
    ['a signed', signedDcApiRequest],
  ])('is decrypted for %s dc_api.jwt request', async (_, dcApiRequest) => {
    const response = await createResponse(dcApiRequest, 'https://example.com')

    await expect(parseResponse(response, dcApiRequest, 'https://example.com')).resolves.toMatchObject({
      authorizationResponsePayload: { vp_token: { pid: ['presentation'] } },
    })
  })

  test.each([
    ['client_id', 'x509_san_dns:other.example.com'],
    ['nonce', 'other-nonce'],
    ['response_uri', 'https://example.com/response?session=other'],
  ])('is not decrypted for a direct_post.jwt request with another %s', async (field, value) => {
    const response = await createResponse(directPostRequest)

    await expect(parseResponse(response, { ...directPostRequest, [field]: value })).rejects.toEqual(failedToDecrypt)
  })

  test('is not decrypted for a dc_api.jwt request with another origin or nonce', async () => {
    const response = await createResponse(signedDcApiRequest, 'https://example.com')

    await expect(parseResponse(response, signedDcApiRequest, 'https://other.example.com')).rejects.toEqual(
      failedToDecrypt
    )
    await expect(
      parseResponse(response, { ...signedDcApiRequest, nonce: 'other-nonce' }, 'https://example.com')
    ).rejects.toEqual(failedToDecrypt)
  })

  test('is not decrypted for a request with another response mode', async () => {
    const response = await createResponse(directPostRequest)

    await expect(parseResponse(response, signedDcApiRequest, 'https://example.com')).rejects.toEqual(failedToDecrypt)
    await expect(parseResponse(response, { ...directPostRequest, response_mode: 'direct_post' })).rejects.toThrow(
      `HPKE can only be used for the response modes 'direct_post.jwt' and 'dc_api.jwt'.`
    )
  })

  // For a signed request the client_id is known, so only the HPKE part needs the origin
  test('throws an error that is not a response of the verifier without the origin of a dc_api.jwt request', async () => {
    const response = await createResponse(signedDcApiRequest, 'https://example.com')
    const error = await parseResponse(response, signedDcApiRequest).catch((error) => error)

    expect(error).toBeInstanceOf(Oauth2Error)
    expect(error).not.toBeInstanceOf(Oauth2ServerErrorResponseError)
    expect(error.message).toContain(`An 'origin' is required`)
  })
})
