import { decodeJwt, type Jwk } from '@owf/jose'
import * as jose from 'jose'
import { describe, expect, test } from 'vitest'
import {
  getSignJwsCallback,
  callbacks as partialCallbacks,
  testAttester as verifier,
} from '../../../oauth2/src/__tests__/util.mjs'
import {
  type CreateOpenid4vpAuthorizationRequestOptions,
  createOpenid4vpAuthorizationRequest,
  type MatchWalletMetadataOptions,
  matchWalletMetadata,
  parseRequestUriPostRequest,
} from '../index.js'

const callbacks = { ...partialCallbacks, signJws: getSignJwsCallback([verifier.privateJwk]) }
const requestUri = 'https://client.example.org/request/vapof4ql2i7m41m68uep'

// The example of OpenID4VP 1.0 Section 5.10
const walletNonce = 'qPmxiNFCR3QTm19POc8u'
const walletMetadata = {
  vp_formats_supported: { 'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] } },
}

const encryptionJwk = { ...verifier.publicJwk, use: 'enc', alg: 'ECDH-ES' } as Jwk
const clientMetadata = {
  jwks: { keys: [encryptionJwk] },
  vp_formats_supported: { 'dc+sd-jwt': {}, mso_mdoc: {} },
  // HAIP 1.0 Section 5
  encrypted_response_enc_values_supported: ['A128GCM', 'A256GCM'],
}

describe('parseRequestUriPostRequest (OpenID4VP 1.0 Section 5.10)', () => {
  test('parses the metadata and the nonce, and ignores unrecognized parameters', () => {
    expect(
      parseRequestUriPostRequest({
        requestUriPostRequest: {
          wallet_metadata: JSON.stringify({ ...walletMetadata, unknown: true }),
          wallet_nonce: walletNonce,
          other: 'value',
        },
      })
    ).toEqual({ metadata: walletMetadata, nonce: walletNonce })
  })

  test('accepts a request without parameters, as both are optional', () => {
    expect(parseRequestUriPostRequest({ requestUriPostRequest: {} })).toEqual({})
  })

  test('keeps the jwks and the client id prefixes of other specifications (Section 10.1)', () => {
    const metadata = {
      ...walletMetadata,
      client_id_prefixes_supported: ['x509_hash', 'com.example.prefix'],
      jwks: { keys: [encryptionJwk] },
    }
    expect(
      parseRequestUriPostRequest({ requestUriPostRequest: { wallet_metadata: JSON.stringify(metadata) } }).metadata
    ).toEqual(metadata)
  })

  test.each([
    ['metadata that is not JSON', { wallet_metadata: 'secret-value' }],
    ['metadata that is not a string', { wallet_metadata: walletMetadata }],
    ['metadata that is not an object', { wallet_metadata: '"secret-value"' }],
    ['an invalid metadata parameter', { wallet_metadata: '{"vp_formats_supported":"secret-value"}' }],
    ['a private key in the metadata', { wallet_metadata: JSON.stringify({ jwks: { keys: [verifier.privateJwk] } }) }],
    ['an empty nonce', { wallet_nonce: '' }],
    ['a repeated nonce', { wallet_nonce: ['secret-value', 'other'] }],
  ])('rejects %s', (_, requestUriPostRequest) => {
    expect(() => parseRequestUriPostRequest({ requestUriPostRequest })).toThrow(
      expect.objectContaining({
        status: 400,
        errorResponse: { error: 'invalid_request', error_description: 'Invalid POST request to the request_uri.' },
        message: expect.not.stringContaining('secret-value'),
      })
    )
  })
})

describe('matchWalletMetadata', () => {
  const match = (options: Partial<MatchWalletMetadataOptions>) =>
    matchWalletMetadata({
      walletMetadata: {},
      clientMetadata,
      responseMode: 'direct_post.jwt',
      requestObjectSigningAlgs: ['ES256', 'ES384'],
      ...options,
    })

  test('returns what both support, in the order of the verifier', () => {
    expect(
      match({
        walletMetadata: {
          ...walletMetadata,
          authorization_encryption_alg_values_supported: ['ECDH-ES'],
          // ISO/IEC 18013-7 requires A256GCM
          authorization_encryption_enc_values_supported: ['A256GCM'],
          request_object_signing_alg_values_supported: ['ES512', 'ES384', 'ES256'],
        },
      })
    ).toEqual({
      vpFormats: ['dc+sd-jwt'],
      responseEncryptionAlgs: ['ECDH-ES'],
      responseEncryptionEncs: ['A256GCM'],
      requestObjectSigningAlgs: ['ES256', 'ES384'],
    })
  })

  test('does not restrict what the wallet does not list', () => {
    expect(match({})).toEqual({
      vpFormats: ['dc+sd-jwt', 'mso_mdoc'],
      responseEncryptionAlgs: ['ECDH-ES'],
      responseEncryptionEncs: ['A128GCM', 'A256GCM'],
      requestObjectSigningAlgs: ['ES256', 'ES384'],
    })
  })

  test.each([
    ['credential format', { vp_formats_supported: { ldp_vc: {} } }, 'vp_formats_not_supported'],
    ["response encryption 'alg'", { authorization_encryption_alg_values_supported: ['RSA-OAEP'] }, 'invalid_request'],
    ["response encryption 'enc'", { authorization_encryption_enc_values_supported: ['A192GCM'] }, 'invalid_request'],
    ["request object signing 'alg'", { request_object_signing_alg_values_supported: ['PS256'] }, 'invalid_request'],
  ])('throws if there is no %s in common', (name, walletMetadata, error) => {
    expect(() => match({ walletMetadata })).toThrow(
      expect.objectContaining({
        errorResponse: { error, error_description: expect.stringContaining(`does not support any ${name}`) },
      })
    )
  })

  test('uses A128GCM if the verifier lists no enc (OpenID4VP 1.0 Section 5.1)', () => {
    const options = { clientMetadata: { jwks: clientMetadata.jwks } }
    expect(match(options).responseEncryptionEncs).toEqual(['A128GCM'])
    expect(() =>
      match({ ...options, walletMetadata: { authorization_encryption_enc_values_supported: ['A256GCM'] } })
    ).toThrow('Supported by the verifier: A128GCM')
  })

  test('uses the encryption parameters from before draft 28', () => {
    expect(
      match({
        clientMetadata: {
          authorization_encrypted_response_alg: 'ECDH-ES',
          authorization_encrypted_response_enc: 'A256GCM',
        },
      })
    ).toMatchObject({ responseEncryptionAlgs: ['ECDH-ES'], responseEncryptionEncs: ['A256GCM'] })
  })

  test.each([
    ['direct_post', clientMetadata],
    ['direct_post.jwt', { authorization_signed_response_alg: 'ES256' }],
  ])('does not match the encryption of a response that is not encrypted (%s)', (responseMode, clientMetadata) => {
    const walletMetadata = { authorization_encryption_enc_values_supported: ['A192GCM'] }
    expect(match({ responseMode, clientMetadata, walletMetadata })).toMatchObject({
      responseEncryptionAlgs: undefined,
      responseEncryptionEncs: undefined,
    })
  })
})

describe('createOpenid4vpAuthorizationRequest with request_uri_method post', () => {
  const create = (options: {
    jar?: Partial<CreateOpenid4vpAuthorizationRequestOptions['jar']>
    wallet?: CreateOpenid4vpAuthorizationRequestOptions['wallet']
    payload?: { wallet_nonce: string }
  }) =>
    createOpenid4vpAuthorizationRequest({
      authorizationRequestPayload: {
        client_id: 'verifier',
        response_type: 'vp_token',
        response_mode: 'direct_post.jwt',
        response_uri: 'https://client.example.org/post',
        nonce: 'n-0S6_WzA2Mj',
        dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }] },
        client_metadata: clientMetadata,
        ...options.payload,
      },
      jar: { jwtSigner: verifier.signer, expiresInSeconds: 300, requestUri, ...options.jar },
      wallet: options.wallet,
      callbacks,
    })

  test('adds the request_uri_method to the authorization request, not to the request object', async () => {
    const { authorizationRequest, authorizationRequestObject, jar } = await create({
      jar: { requestUriMethod: 'post' },
    })

    const params = { client_id: 'verifier', request_uri: requestUri, request_uri_method: 'post' }
    expect(authorizationRequestObject).toEqual(params)
    expect(Object.fromEntries(new URL(authorizationRequest as string).searchParams)).toEqual(params)
    expect(decodeJwt({ jwt: jar?.authorizationRequestJwt as string }).payload).not.toHaveProperty('request_uri_method')
  })

  test('adds the wallet_nonce to the request object and keeps the client metadata', async () => {
    const wallet = parseRequestUriPostRequest({
      requestUriPostRequest: {
        wallet_metadata: JSON.stringify({
          ...walletMetadata,
          authorization_encryption_enc_values_supported: ['A256GCM'],
        }),
        wallet_nonce: walletNonce,
      },
    })
    const { jar } = await create({ wallet })

    expect(decodeJwt({ jwt: jar?.authorizationRequestJwt as string }).payload).toMatchObject({
      wallet_nonce: walletNonce,
      client_metadata: clientMetadata,
    })
  })

  test('rejects a wallet_nonce that is not the one of the wallet', async () => {
    await expect(create({ wallet: { nonce: walletNonce }, payload: { wallet_nonce: 'other' } })).rejects.toThrow(
      'MUST match the wallet "nonce"'
    )
  })

  test.each([
    ['client metadata', { authorization_encryption_enc_values_supported: ['A192GCM'] }, "response encryption 'enc'"],
    ['signer', { request_object_signing_alg_values_supported: ['PS256'] }, "request object signing 'alg'"],
  ])('rejects a %s the wallet does not support', async (_, metadata, message) => {
    await expect(create({ wallet: { metadata } })).rejects.toThrow(message)
  })

  test('encrypts the request object to a key of the wallet', async () => {
    const { publicKey, privateKey } = await jose.generateKeyPair('ECDH-ES', { extractable: true })
    const publicJwk = (await jose.exportJWK(publicKey)) as Jwk

    const { jar } = await createOpenid4vpAuthorizationRequest({
      authorizationRequestPayload: {
        client_id: 'verifier',
        response_type: 'vp_token',
        response_mode: 'direct_post',
        response_uri: 'https://client.example.org/post',
        nonce: 'n-0S6_WzA2Mj',
      },
      jar: {
        jwtSigner: verifier.signer,
        jweEncryptor: { method: 'jwk', publicJwk, alg: 'ECDH-ES', enc: 'A256GCM' },
        expiresInSeconds: 300,
        requestUri,
      },
      wallet: { nonce: walletNonce, metadata: { jwks: { keys: [publicJwk] } } },
      callbacks: {
        ...callbacks,
        encryptJwe: async (encryptor, data) => ({
          jwe: await new jose.CompactEncrypt(new TextEncoder().encode(data))
            .setProtectedHeader({ alg: encryptor.alg, enc: encryptor.enc as string })
            .encrypt(publicKey),
          encryptionJwk: publicJwk,
        }),
      },
    })

    const { plaintext } = await jose.compactDecrypt(jar?.authorizationRequestJwt as string, privateKey)
    expect(decodeJwt({ jwt: new TextDecoder().decode(plaintext) }).payload).toMatchObject({ wallet_nonce: walletNonce })
  })
})
