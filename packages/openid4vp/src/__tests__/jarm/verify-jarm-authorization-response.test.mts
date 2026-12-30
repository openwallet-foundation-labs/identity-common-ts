import { Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'
import { base64url, stringToBytes } from '@owf/identity-common'
import { type DecryptJweCallbackOptions, JoseError, type Jwk, signJwt } from '@owf/jose'
import * as jose from 'jose'
import { describe, expect, test } from 'vitest'
import { callbacks, getSignJwsCallback } from '../../../../oauth2/src/__tests__/util.mjs'
import { verifyJarmAuthorizationResponse } from '../../jarm/jarm-authorization-response/verify-jarm-authorization-response.js'

const now = new Date('2026-01-01T00:00:00.000Z')
const seconds = (date: Date) => Math.floor(date.getTime() / 1000)

const authorizationRequestPayload = {
  client_id: 'verifier',
  response_type: 'vp_token',
  response_mode: 'direct_post.jwt',
  response_uri: 'https://verifier.example/response',
  nonce: 'nonce',
} as const

const generateKeyPair = async () => {
  const { privateKey, publicKey } = await jose.generateKeyPair('ES256', { extractable: true })
  return { privateJwk: (await jose.exportJWK(privateKey)) as Jwk, publicJwk: (await jose.exportJWK(publicKey)) as Jwk }
}

const createResponse = async (header: Record<string, unknown>, signedBy: Awaited<ReturnType<typeof generateKeyPair>>) =>
  (
    await signJwt({
      header,
      payload: { iss: 'https://wallet.example', aud: 'verifier', exp: seconds(now) + 60, vp_token: { pid: ['vp'] } },
      signer: { method: 'jwk', alg: 'ES256', publicJwk: signedBy.publicJwk },
      signJwsCallback: getSignJwsCallback([signedBy.privateJwk]),
    })
  ).jwt

const verify = (jarmAuthorizationResponseJwt: string) =>
  verifyJarmAuthorizationResponse({
    jarmAuthorizationResponseJwt,
    authorizationRequestPayload,
    expectedClientId: 'verifier',
    callbacks,
    now,
  })

// JARM Section 2.4: the signing key is identified by the header of the response
describe('verifyJarmAuthorizationResponse with a signed response', () => {
  test('rejects a response whose header has no kid, jwk or x5c as invalid_request', async () => {
    const wallet = await generateKeyPair()

    const error = await verify(await createResponse({}, wallet)).catch((error) => error)
    expect(error).toBeInstanceOf(Oauth2ServerErrorResponseError)
    expect(error.errorResponse.error).toBe('invalid_request')
    expect(error.errorResponse.error_description).toBe('Invalid JWS protected header')
    expect(error.status).toBe(400)
    expect(error.cause).toBeInstanceOf(JoseError)
    expect(error.cause.message).toContain(`'kid', 'jwk' or 'x5c'`)
  })

  test('throws an invalid option of the verifier as is', async () => {
    const wallet = await generateKeyPair()

    await expect(
      verifyJarmAuthorizationResponse({
        jarmAuthorizationResponseJwt: await createResponse({ jwk: wallet.publicJwk }, wallet),
        authorizationRequestPayload,
        expectedClientId: 'verifier',
        callbacks,
        now,
        allowedSkewInSeconds: -1,
      })
    ).rejects.toMatchObject({ name: 'JoseError', issues: [expect.objectContaining({ code: 'invalid_argument' })] })
  })

  test('keeps the jose error as cause when the signature does not verify', async () => {
    const [wallet, other] = await Promise.all([generateKeyPair(), generateKeyPair()])

    await expect(verify(await createResponse({ jwk: wallet.publicJwk }, wallet))).resolves.toMatchObject({
      issuer: 'https://wallet.example',
    })

    const [header, payload] = (await createResponse({ jwk: wallet.publicJwk }, wallet)).split('.')
    const [, , otherSignature] = (await createResponse({ jwk: other.publicJwk }, other)).split('.')
    const error = await verify(`${header}.${payload}.${otherSignature}`).catch((error) => error)
    expect(error).toBeInstanceOf(Oauth2ServerErrorResponseError)
    expect(error.errorResponse.error_description).toBe('The signature of the JARM authorization response is not valid.')
    expect(error.cause).toBeInstanceOf(JoseError)
    expect((error.cause as JoseError).findIssue('invalid_signature')).toBeDefined()
  })
})

// OpenID4VP 1.0 Section 8.3
describe('verifyJarmAuthorizationResponse with an encrypted response', () => {
  const jwk = { kty: 'EC', crv: 'P-256', x: 'x', y: 'y', use: 'enc' }
  const ecdhJwk = { ...jwk, alg: 'ECDH-ES', kid: 'ecdh-key' }
  const otherEcdhJwk = { ...ecdhJwk, kid: 'other-ecdh-key' }
  const hpkeJwk = { ...jwk, alg: 'HPKE-0', kid: 'hpke-key' }

  // Only the header is read before the decryptJwe callback, which returns the payload
  const jwe = (header: Record<string, unknown>) =>
    header.enc
      ? `${base64url.encode(stringToBytes(JSON.stringify(header)))}..aXY.Y3Q.dGFn`
      : `${base64url.encode(stringToBytes(JSON.stringify(header)))}.ZWs..Y3Q.`

  const decrypt = async (header: Record<string, unknown>, keys?: Jwk[]) => {
    const calls: Array<DecryptJweCallbackOptions | undefined> = []
    const result = await verifyJarmAuthorizationResponse({
      jarmAuthorizationResponseJwt: jwe(header),
      authorizationRequestPayload: { ...authorizationRequestPayload, client_metadata: keys && { jwks: { keys } } },
      expectedClientId: 'verifier',
      callbacks: {
        ...callbacks,
        decryptJwe: (_, options) => {
          calls.push(options)
          return { decrypted: true, decryptionJwk: options?.jwk as Jwk, payload: '{"vp_token":{"pid":["vp"]}}' }
        },
      },
      now,
    }).catch((error) => error)

    return { result, calls }
  }

  test('decrypts HPKE with the key and session_info of the request', async () => {
    const { result, calls } = await decrypt({ alg: 'HPKE-0', kid: 'hpke-key' }, [ecdhJwk, hpkeJwk])

    expect(result).toMatchObject({ type: 'Encrypted', decryptionJwk: hpkeJwk })
    expect(calls).toEqual([{ jwk: hpkeJwk, info: expect.any(Uint8Array) }])
  })

  // For example with OpenID Federation, where the keys are in the metadata of the verifier
  test('leaves the key to the decryptJwe callback when the request has no keys', async () => {
    const { calls } = await decrypt({ alg: 'HPKE-0', kid: 'hpke-key' })

    expect(calls).toEqual([{ jwk: undefined, info: expect.any(Uint8Array) }])
  })

  test.each([
    ['the key with the kid', { alg: 'ECDH-ES', enc: 'A128GCM', kid: 'ecdh-key' }, [otherEcdhJwk, ecdhJwk], ecdhJwk],
    ['the key with the alg, without a kid', { alg: 'ECDH-ES', enc: 'A128GCM' }, [hpkeJwk, ecdhJwk], ecdhJwk],
    [
      'a key without an alg',
      { alg: 'ECDH-ES', enc: 'A128GCM', kid: 'key' },
      [{ ...jwk, kid: 'key' }],
      { ...jwk, kid: 'key' },
    ],
  ])('decrypts ECDH-ES with %s, and without a session_info', async (_, header, keys, expected) => {
    const { calls } = await decrypt(header, keys)

    expect(calls).toEqual([{ jwk: expected, info: undefined }])
  })

  test.each([
    ['HPKE without a kid', { alg: 'HPKE-0' }, hpkeJwk],
    ['HPKE with an unknown kid', { alg: 'HPKE-0', kid: 'other-key' }, hpkeJwk],
    ['HPKE for a key for ECDH-ES', { alg: 'HPKE-0', kid: 'ecdh-key' }, ecdhJwk],
    ['ECDH-ES for a key for HPKE', { alg: 'ECDH-ES', enc: 'A128GCM', kid: 'hpke-key' }, hpkeJwk],
  ])('rejects %s before decrypting it', async (_, header, key) => {
    const { result, calls } = await decrypt(header, [key])

    expect(result).toBeInstanceOf(Oauth2ServerErrorResponseError)
    expect(result.errorResponse).toEqual({
      error: 'invalid_request',
      error_description: `The 'alg' and 'kid' of the JARM authorization response do not match an encryption key of the authorization request.`,
    })
    expect(calls).toEqual([])
  })
})
