import { Headers } from '@openid4vc/utils'
import { calculateJwkThumbprint, type Jwk } from '@owf/jose'
import * as jose from 'jose'
import { beforeAll, describe, expect, test, vi } from 'vitest'
import { verifyClientCredentialsAccessTokenRequest } from '../access-token/verify-access-token-request'
import { parsePushedAuthorizationRequest } from '../authorization-request/parse-pushed-authorization-request'
import { verifyPushedAuthorizationRequest } from '../authorization-request/verify-pushed-authorization-request'
import { createClientAttestationJwt } from '../client-attestation/client-attestation'
import {
  type ClientAuthenticationCallback,
  clientAuthenticationAnonymous,
  clientAuthenticationClientAttestationJwt,
  clientAuthenticationClientAttestationJwtDpop,
  clientAuthenticationClientSecretBasic,
  clientAuthenticationClientSecretPost,
  clientAuthenticationNone,
  SupportedClientAuthenticationMethod,
} from '../client-authentication'
import { createJarAuthorizationRequest } from '../jar/create-jar-authorization-request'
import {
  type ClientAuthenticationVerificationOptions,
  parseClientAuthentication,
  verifyClientAuthentication,
} from '../verify-client-authentication'
import { callbacks as baseCallbacks, getSignJwsCallback, testAttester } from './util.mjs'

const authorizationServerMetadata = {
  issuer: 'https://server.com',
  token_endpoint: 'https://server.com/token',
  pushed_authorization_request_endpoint: 'https://server.com/par',
}
const url = authorizationServerMetadata.pushed_authorization_request_endpoint
const credentials = { clientId: 'urn:wallet é', clientSecret: 'a:b +%' }

const Method = SupportedClientAuthenticationMethod
const allMethods: ClientAuthenticationVerificationOptions['allowedMethods'] = [...Object.values(Method), 'anonymous']

let publicJwk: Jwk
let thumbprint: string
let clientAttestationJwt: string
let callbacks: typeof baseCallbacks & { signJws: ReturnType<typeof getSignJwsCallback> }

beforeAll(async () => {
  const keyPair = await jose.generateKeyPair('ES256', { extractable: true })
  publicJwk = (await jose.exportJWK(keyPair.publicKey)) as Jwk
  callbacks = {
    ...baseCallbacks,
    signJws: getSignJwsCallback([(await jose.exportJWK(keyPair.privateKey)) as Jwk]),
  }
  thumbprint = await calculateJwkThumbprint({ hashAlgorithm: 'sha-256', hashCallback: callbacks.hash, jwk: publicJwk })
  clientAttestationJwt = await createClientAttestationJwt({
    callbacks,
    clientId: 'wallet',
    confirmation: { jwk: publicJwk },
    expiresAt: new Date(Date.now() + 3600 * 1000),
    signer: testAttester.signer,
  })
})

/** Applies the client authentication of the client side to a request. */
async function authenticate(clientAuthentication: ClientAuthenticationCallback, body: Record<string, unknown> = {}) {
  const headers = new Headers()
  await clientAuthentication({
    authorizationServerMetadata,
    url,
    method: 'POST',
    headers,
    contentType: 'application/x-www-form-urlencoded',
    body,
  })
  return { headers, body }
}

const basic = (value: string) => new Headers({ Authorization: `Basic ${btoa(value)}` })
const verifyClientSecret = ({ clientId, clientSecret }: { clientId: string; clientSecret: string }) =>
  clientId === credentials.clientId && clientSecret === credentials.clientSecret

describe('parseClientAuthentication', () => {
  test('recognizes every method the client side can create', async () => {
    const parse = async (clientAuthentication: ClientAuthenticationCallback) =>
      parseClientAuthentication(await authenticate(clientAuthentication))

    expect(await parse(clientAuthenticationClientSecretBasic(credentials))).toEqual({
      method: Method.ClientSecretBasic,
      ...credentials,
    })
    expect(await parse(clientAuthenticationClientSecretPost(credentials))).toEqual({
      method: Method.ClientSecretPost,
      ...credentials,
    })
    expect(await parse(clientAuthenticationNone({ clientId: 'wallet' }))).toEqual({
      method: Method.None,
      clientId: 'wallet',
    })
    expect(await parse(clientAuthenticationAnonymous())).toEqual({ method: 'anonymous' })
    expect(await parse(clientAuthenticationClientAttestationJwt({ clientAttestationJwt, callbacks }))).toEqual({
      method: Method.ClientAttestationJwt,
      clientAttestationJwt,
      clientAttestationPopJwt: expect.any(String),
    })
    expect(await parse(clientAuthenticationClientAttestationJwtDpop({ clientAttestationJwt, callbacks }))).toEqual({
      method: Method.ClientAttestationJwtDpop,
      clientAttestationJwt,
    })
  })

  test('parses the example of RFC 6749 Section 2.3.1, with a case-insensitive scheme', () => {
    for (const scheme of ['Basic', 'basic']) {
      const headers = new Headers({ Authorization: `${scheme} czZCaGRSa3F0Mzo3RmpmcDBaQnIxS3REUmJuZlZkbUl3` })
      expect(parseClientAuthentication({ headers, body: {} })).toEqual({
        method: Method.ClientSecretBasic,
        clientId: 's6BhdRkqt3',
        clientSecret: '7Fjfp0ZBr1KtDRbnfVdmIw',
      })
    }
  })

  // RFC 6749 Section 2.3
  test('rejects a request with more than one method', async () => {
    const body = { client_id: 'wallet', client_secret: 'secret' }
    const attestation = (
      await authenticate(clientAuthenticationClientAttestationJwt({ clientAttestationJwt, callbacks }))
    ).headers
    const invalidRequest = expect.objectContaining({
      errorResponse: expect.objectContaining({ error: 'invalid_request' }),
    })

    expect(() => parseClientAuthentication({ headers: basic('wallet:secret'), body })).toThrow(invalidRequest)
    expect(() => parseClientAuthentication({ headers: attestation, body })).toThrow(invalidRequest)
    attestation.set('Authorization', `Basic ${btoa('wallet:secret')}`)
    expect(() => parseClientAuthentication({ headers: attestation, body: {} })).toThrow(invalidRequest)
  })

  // RFC 6749 Section 5.2: a 401 with `WWW-Authenticate` if the client used the `Authorization` header
  test.each([
    ['no separator', `Basic ${btoa('wallet')}`],
    ['no client id', `Basic ${btoa(':secret')}`],
    ['invalid base64', 'Basic *'],
    ['invalid percent-encoding', `Basic ${btoa('wallet:%')}`],
    ['invalid UTF-8', 'Basic /zph'],
    ['no credentials', 'Basic'],
    ['two headers', `Basic ${btoa('a:b')}, Basic ${btoa('a:b')}`],
  ])('rejects Basic credentials with %s', (_, authorization) => {
    expect(() =>
      parseClientAuthentication({ headers: new Headers({ Authorization: authorization }), body: {} })
    ).toThrow(
      expect.objectContaining({
        status: 401,
        errorResponse: expect.objectContaining({ error: 'invalid_client' }),
        headers: { 'WWW-Authenticate': expect.stringMatching(/^Basic realm=/) },
      })
    )
  })

  test('rejects a client_id of another client than the Basic credentials', () => {
    const headers = basic('wallet:secret')
    expect(parseClientAuthentication({ headers, body: { client_id: 'wallet' } })).toMatchObject({ clientId: 'wallet' })
    expect(() => parseClientAuthentication({ headers, body: { client_id: 'other' } })).toThrow(
      expect.objectContaining({ errorResponse: expect.objectContaining({ error: 'invalid_client' }) })
    )
  })

  test.each([
    { client_secret: 'secret' },
    { client_id: '' },
    { client_id: ['a', 'b'] },
    { client_id: 'a', client_secret: 1 },
  ])('rejects the invalid body %j', (body) => {
    expect(() => parseClientAuthentication({ headers: new Headers(), body })).toThrow(
      expect.objectContaining({ errorResponse: expect.objectContaining({ error: 'invalid_request' }) })
    )
  })
})

describe('verifyClientAuthentication', () => {
  const verify = async (
    request: { headers: Headers; body: Record<string, unknown> },
    options?: Partial<ClientAuthenticationVerificationOptions>,
    dpop?: { jwkThumbprint: string; jwk?: Jwk }
  ) =>
    verifyClientAuthentication({
      clientAuthentication: {
        ...parseClientAuthentication(request),
        allowedMethods: allMethods,
        verifyClientSecret,
        ...options,
      },
      authorizationServerMetadata,
      callbacks,
      dpop,
    })
  const invalidClient = { errorResponse: { error: 'invalid_client' } }

  test.each([
    { method: Method.ClientSecretBasic, create: clientAuthenticationClientSecretBasic },
    { method: Method.ClientSecretPost, create: clientAuthenticationClientSecretPost },
  ])('verifies the client secret for $method', async ({ method, create }) => {
    const request = await authenticate(create(credentials))

    await expect(verify(request)).resolves.toEqual({ method, clientId: credentials.clientId })
    await expect(verify(request, { verifyClientSecret: async () => false })).rejects.toMatchObject(invalidClient)
    await expect(verify(request, { expectedClientId: 'other' })).rejects.toMatchObject(invalidClient)
    await expect(verify(request, { verifyClientSecret: undefined })).rejects.toMatchObject({
      status: 500,
      errorResponse: { error: 'server_error' },
    })
  })

  test('does not check the secret of a method that is not allowed', async () => {
    const verifySecret = vi.fn(() => true)
    await expect(
      verify(await authenticate(clientAuthenticationClientSecretBasic(credentials)), {
        allowedMethods: [Method.ClientSecretPost],
        verifyClientSecret: verifySecret,
      })
    ).rejects.toMatchObject({ ...invalidClient, status: 401, headers: { 'WWW-Authenticate': expect.any(String) } })
    expect(verifySecret).not.toHaveBeenCalled()
  })

  test('rejects none and anonymous unless they are allowed', async () => {
    const none = await authenticate(clientAuthenticationNone({ clientId: 'wallet' }))
    const anonymous = await authenticate(clientAuthenticationAnonymous())

    await expect(verify(none)).resolves.toEqual({ method: Method.None, clientId: 'wallet' })
    await expect(verify(anonymous)).resolves.toEqual({ method: 'anonymous' })
    await expect(verify(none, { expectedClientId: 'other' })).rejects.toMatchObject(invalidClient)
    for (const request of [none, anonymous]) {
      await expect(verify(request, { allowedMethods: [Method.ClientAttestationJwt] })).rejects.toMatchObject(
        invalidClient
      )
      await expect(verify(request, { expectedConfirmationJwkThumbprint: thumbprint })).rejects.toMatchObject(
        invalidClient
      )
    }
  })

  // Attestation-Based Client Authentication draft 12 Section 7.5
  test('rejects a client attestation of another client than the client_id of the request', async () => {
    const clientAuthentication = clientAuthenticationClientAttestationJwt({ clientAttestationJwt, callbacks })

    await expect(verify(await authenticate(clientAuthentication, { client_id: 'wallet' }))).resolves.toMatchObject({
      method: Method.ClientAttestationJwt,
      clientId: 'wallet',
      clientAttestation: { confirmationJwkThumbprint: thumbprint },
    })
    await expect(verify(await authenticate(clientAuthentication, { client_id: 'other' }))).rejects.toMatchObject(
      invalidClient
    )
    await expect(verify(await authenticate(clientAuthentication), { expectedClientId: 'other' })).rejects.toMatchObject(
      invalidClient
    )
  })

  test('checks the challenge, the client instance key and the DPoP key of a client attestation', async () => {
    const request = await authenticate(
      clientAuthenticationClientAttestationJwt({ clientAttestationJwt, callbacks, challenge: 'challenge' })
    )

    await expect(
      verify(
        request,
        {
          expectedChallenge: 'challenge',
          expectedConfirmationJwkThumbprint: thumbprint,
          ensureConfirmationKeyMatchesDpopKey: true,
        },
        { jwkThumbprint: thumbprint }
      )
    ).resolves.toMatchObject({ clientId: 'wallet' })
    await expect(verify(request, { expectedChallenge: 'new' })).rejects.toMatchObject({
      errorResponse: { error: 'use_attestation_challenge' },
      headers: { 'OAuth-Client-Attestation-Challenge': 'new' },
    })
    await expect(verify(request, { expectedConfirmationJwkThumbprint: 'other' })).rejects.toMatchObject(invalidClient)
    await expect(
      verify(request, { ensureConfirmationKeyMatchesDpopKey: true }, { jwkThumbprint: 'other' })
    ).rejects.toMatchObject({ errorResponse: { error: 'invalid_request' } })
  })

  // draft 12 Section 5.2: `dpop_jkt` can't substitute for the DPoP proof
  test('requires a verified DPoP proof with the client instance key for attest_jwt_client_auth_dpop', async () => {
    const request = await authenticate(
      clientAuthenticationClientAttestationJwtDpop({ clientAttestationJwt, callbacks })
    )

    await expect(verify(request, {}, { jwkThumbprint: thumbprint, jwk: publicJwk })).resolves.toMatchObject({
      method: Method.ClientAttestationJwtDpop,
      clientId: 'wallet',
    })
    await expect(verify(request)).rejects.toMatchObject(invalidClient)
    await expect(verify(request, {}, { jwkThumbprint: thumbprint })).rejects.toMatchObject(invalidClient)
    await expect(verify(request, {}, { jwkThumbprint: 'other', jwk: publicJwk })).rejects.toMatchObject({
      errorResponse: { error: 'invalid_request' },
    })
  })
})

describe('client authentication of requests', () => {
  const authorizationRequest = { response_type: 'code', client_id: 'wallet' }

  test('verifies attest_jwt_client_auth_dpop in a pushed authorization request, and rejects dpop_jkt for it', async () => {
    const { headers, body } = await authenticate(
      clientAuthenticationClientAttestationJwtDpop({ clientAttestationJwt, callbacks }),
      { ...authorizationRequest, dpop_jkt: thumbprint }
    )
    const verify = async () => {
      const request = { headers, method: 'POST', url } as const
      const parsed = await parsePushedAuthorizationRequest({ request, authorizationRequest: body, callbacks: {} })
      return verifyPushedAuthorizationRequest({
        authorizationRequest: parsed.authorizationRequest,
        authorizationServerMetadata,
        request,
        callbacks,
        dpop: parsed.dpop,
        clientAuthentication: {
          ...parsed.clientAuthentication,
          allowedMethods: [Method.ClientAttestationJwtDpop],
        },
      })
    }

    await expect(verify()).resolves.toMatchObject({
      dpop: { jwkThumbprint: thumbprint },
      clientAuthentication: { method: Method.ClientAttestationJwtDpop, clientId: 'wallet' },
    })
    headers.delete('DPoP')
    await expect(verify()).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
  })

  // RFC 9126 Section 3: the client authentication parameters are next to the request object
  test('takes the client secret of a pushed JAR from outside the request object', async () => {
    const signer = { method: 'jwk', alg: 'ES256', publicJwk } as const
    const createJar = async (payload: Record<string, unknown>) =>
      (
        await createJarAuthorizationRequest({
          authorizationRequestPayload: { ...authorizationRequest, ...payload },
          jwtSigner: signer,
          expiresInSeconds: 60,
          callbacks: { ...callbacks, encryptJwe: () => Promise.reject(new Error('not used')) },
        })
      ).jarAuthorizationRequest
    const parse = async (body: Record<string, unknown>) =>
      (
        await parsePushedAuthorizationRequest({
          request: { headers: new Headers(), method: 'POST', url },
          authorizationRequest: body,
          callbacks: {},
        })
      ).clientAuthentication

    expect(await parse({ ...(await createJar({})), client_secret: 'secret' })).toEqual({
      method: Method.ClientSecretPost,
      clientId: 'wallet',
      clientSecret: 'secret',
    })
    expect(await parse(await createJar({ client_secret: 'secret' }))).toEqual({
      method: Method.None,
      clientId: 'wallet',
    })
  })

  // RFC 6749 Section 4.4
  test('rejects a client that does not authenticate for the client credentials grant', async () => {
    const request = { headers: new Headers(), method: 'POST', url: authorizationServerMetadata.token_endpoint } as const
    const verify = (body: Record<string, unknown>, headers = new Headers()) =>
      verifyClientCredentialsAccessTokenRequest({
        authorizationServerMetadata,
        request,
        callbacks,
        clientAuthentication: {
          ...parseClientAuthentication({ headers, body }),
          allowedMethods: allMethods,
          verifyClientSecret: () => true,
        },
      })

    await expect(verify({}, basic('wallet:secret'))).resolves.toMatchObject({
      clientAuthentication: { method: Method.ClientSecretBasic, clientId: 'wallet' },
    })
    for (const body of [{}, { client_id: 'wallet' }]) {
      await expect(verify(body)).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
    }
  })
})
