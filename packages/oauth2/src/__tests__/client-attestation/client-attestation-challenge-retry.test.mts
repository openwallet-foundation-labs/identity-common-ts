import { CommonMediaTypes } from '@owf/identity-common'
import type { Jwk } from '@owf/jose'
import { decodeJwt } from '@owf/jose'
import * as jose from 'jose'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { createClientAttestationJwt } from '../../client-attestation/client-attestation'
import {
  oauthClientAttestationChallengeHeader,
  oauthClientAttestationPopHeader,
  zClientAttestationPopJwtHeader,
  zClientAttestationPopJwtPayload,
} from '../../client-attestation/z-client-attestation'
import {
  type ClientAuthenticationCallback,
  clientAuthenticationClientAttestationJwt,
  clientAuthenticationClientAttestationJwtDpop,
} from '../../client-authentication'
import type { RequestDpopOptions } from '../../dpop/dpop'
import { zDpopJwtHeader, zDpopJwtPayload } from '../../dpop/z-dpop'
import { Oauth2Client } from '../../Oauth2Client'
import { callbacks, getSignJwsCallback, testAttester } from '../util.mjs'

const server = setupServer()

const parEndpoint = 'https://auth.example.com/par'
const authorizationChallengeEndpoint = 'https://auth.example.com/authorize-challenge'

const authorizationServerMetadata = {
  issuer: 'https://auth.example.com',
  token_endpoint: 'https://auth.example.com/token',
  authorization_endpoint: 'https://auth.example.com/authorize',
}

const useAttestationChallenge = (challenge: string, headers?: Record<string, string>) =>
  HttpResponse.json(
    { error: 'use_attestation_challenge' },
    { status: 400, headers: { [oauthClientAttestationChallengeHeader]: challenge, ...headers } }
  )

const useDpopNonce = (nonce: string, headers?: Record<string, string>) =>
  HttpResponse.json({ error: 'use_dpop_nonce' }, { status: 400, headers: { 'DPoP-Nonce': nonce, ...headers } })

describe('Client Attestation challenge and DPoP nonce retry', () => {
  let signJws: ReturnType<typeof getSignJwsCallback>
  let clientAttestationJwt: string
  let dpop: RequestDpopOptions

  beforeAll(async () => {
    server.listen()

    const { publicKey, privateKey } = await jose.generateKeyPair('ES256', { extractable: true })
    const publicJwk = (await jose.exportJWK(publicKey)) as Jwk
    signJws = getSignJwsCallback([(await jose.exportJWK(privateKey)) as Jwk])
    dpop = { signer: { method: 'jwk', alg: 'ES256', publicJwk } }

    clientAttestationJwt = await createClientAttestationJwt({
      callbacks: { signJws },
      clientId: 'wallet',
      confirmation: { jwk: publicJwk },
      expiresAt: new Date(Date.now() + 3600 * 1000),
      signer: testAttester.signer,
    })
  })

  afterEach(() => server.resetHandlers())
  afterAll(() => server.close())

  /**
   * Answers the requests to the endpoint with the responses in order, and records the challenge of the
   * Client Attestation PoP and the nonce of the DPoP proof of each request.
   */
  function mockEndpoint(endpoint: string, responses: HttpResponse<any>[]) {
    const requests: { challenge?: string; nonce?: string }[] = []

    server.use(
      http.post(endpoint, ({ request }) => {
        const pop = request.headers.get(oauthClientAttestationPopHeader)
        const dpopJwt = request.headers.get('DPoP')

        requests.push({
          challenge: pop
            ? decodeJwt({
                jwt: pop,
                headerSchema: zClientAttestationPopJwtHeader,
                payloadSchema: zClientAttestationPopJwtPayload,
              }).payload.challenge
            : undefined,
          nonce: dpopJwt
            ? decodeJwt({ jwt: dpopJwt, headerSchema: zDpopJwtHeader, payloadSchema: zDpopJwtPayload }).payload.nonce
            : undefined,
        })

        return responses[requests.length - 1] ?? HttpResponse.json({ error: 'server_error' }, { status: 500 })
      })
    )

    return requests
  }

  function createClient(clientAuthentication?: ClientAuthenticationCallback) {
    return new Oauth2Client({
      callbacks: {
        ...callbacks,
        fetch,
        signJws,
        clientAuthentication:
          clientAuthentication ??
          clientAuthenticationClientAttestationJwt({
            clientAttestationJwt,
            callbacks: { signJws, generateRandom: callbacks.generateRandom },
          }),
      },
    })
  }

  const createDpopClientAuthentication = (challenge?: string) =>
    clientAuthenticationClientAttestationJwtDpop({
      clientAttestationJwt,
      callbacks: { signJws, generateRandom: callbacks.generateRandom, hash: callbacks.hash },
      challenge,
    })

  describe.each([
    {
      name: 'pushed authorization request',
      endpoint: parEndpoint,
      send: (client: Oauth2Client, dpop?: RequestDpopOptions, attestationChallenge?: string) =>
        client.createAuthorizationRequestUrl({
          authorizationServerMetadata: {
            ...authorizationServerMetadata,
            pushed_authorization_request_endpoint: parEndpoint,
          },
          clientId: 'wallet',
          dpop,
          attestationChallenge,
        }),
      success: (headers?: Record<string, string>) =>
        HttpResponse.json({ request_uri: 'urn:request', expires_in: 60 }, { status: 201, headers }),
    },
    {
      name: 'authorization challenge request',
      endpoint: authorizationChallengeEndpoint,
      send: (client: Oauth2Client, dpop?: RequestDpopOptions, attestationChallenge?: string) =>
        client.sendAuthorizationChallengeRequest({
          authorizationServerMetadata: {
            ...authorizationServerMetadata,
            authorization_challenge_endpoint: authorizationChallengeEndpoint,
          },
          dpop,
          attestationChallenge,
        }),
      success: (headers?: Record<string, string>) => HttpResponse.json({ authorization_code: 'code' }, { headers }),
    },
  ])('$name', ({ endpoint, send, success }) => {
    test('retries with the challenge of the server', async () => {
      const requests = mockEndpoint(endpoint, [useAttestationChallenge('challenge-1'), success()])

      await send(createClient())

      expect(requests).toEqual([{}, { challenge: 'challenge-1' }])
    })

    test('does not retry a second use_attestation_challenge error', async () => {
      const requests = mockEndpoint(endpoint, [
        useAttestationChallenge('challenge-1'),
        useAttestationChallenge('challenge-2'),
        success(),
      ])

      await expect(send(createClient())).rejects.toMatchObject({
        errorResponse: { error: 'use_attestation_challenge' },
      })
      expect(requests).toEqual([{}, { challenge: 'challenge-1' }])
    })

    test('uses the attestationChallenge option for the first request, and returns it without a newer one', async () => {
      const requests = mockEndpoint(endpoint, [success()])

      await expect(send(createClient(), undefined, 'challenge-0')).resolves.toMatchObject({
        attestationChallenge: 'challenge-0',
      })
      expect(requests).toEqual([{ challenge: 'challenge-0' }])
    })

    test('returns a new challenge from a successful response', async () => {
      mockEndpoint(endpoint, [success({ [oauthClientAttestationChallengeHeader]: 'next-challenge' })])

      await expect(send(createClient())).resolves.toMatchObject({ attestationChallenge: 'next-challenge' })
    })

    test('keeps the DPoP nonce when retrying with the challenge', async () => {
      const requests = mockEndpoint(endpoint, [
        useDpopNonce('nonce-1'),
        useAttestationChallenge('challenge-1'),
        success(),
      ])

      await send(createClient(), dpop)

      expect(requests).toEqual([{}, { nonce: 'nonce-1' }, { nonce: 'nonce-1', challenge: 'challenge-1' }])
    })

    test('keeps the challenge when retrying with the DPoP nonce', async () => {
      const requests = mockEndpoint(endpoint, [
        useAttestationChallenge('challenge-1'),
        useDpopNonce('nonce-1'),
        success({ 'DPoP-Nonce': 'nonce-2' }),
      ])

      await expect(send(createClient(), dpop)).resolves.toMatchObject({ dpop: { nonce: 'nonce-2' } })
      expect(requests).toEqual([{}, { challenge: 'challenge-1' }, { nonce: 'nonce-1', challenge: 'challenge-1' }])
    })

    test('uses a new DPoP nonce of the use_attestation_challenge error', async () => {
      const requests = mockEndpoint(endpoint, [
        useDpopNonce('nonce-1'),
        useAttestationChallenge('challenge-1', { 'DPoP-Nonce': 'nonce-2' }),
        success(),
      ])

      await send(createClient(), dpop)

      expect(requests).toEqual([{}, { nonce: 'nonce-1' }, { nonce: 'nonce-2', challenge: 'challenge-1' }])
    })

    test('uses a new challenge of the use_dpop_nonce error', async () => {
      const requests = mockEndpoint(endpoint, [
        useAttestationChallenge('challenge-1'),
        useDpopNonce('nonce-1', { [oauthClientAttestationChallengeHeader]: 'challenge-2' }),
        success(),
      ])

      await expect(send(createClient(), dpop)).resolves.toMatchObject({ attestationChallenge: 'challenge-2' })
      expect(requests).toEqual([{}, { challenge: 'challenge-1' }, { nonce: 'nonce-1', challenge: 'challenge-2' }])
    })

    test('throws the error response when use_attestation_challenge comes without a challenge', async () => {
      const requests = mockEndpoint(endpoint, [
        HttpResponse.json({ error: 'use_attestation_challenge' }, { status: 400 }),
      ])

      await expect(send(createClient())).rejects.toMatchObject({
        errorResponse: { error: 'use_attestation_challenge' },
        response: { status: 400 },
      })
      expect(requests).toHaveLength(1)
    })

    test('does not retry use_dpop_nonce without the dpop option', async () => {
      const requests = mockEndpoint(endpoint, [useDpopNonce('nonce-1'), success()])

      await expect(send(createClient())).rejects.toMatchObject({ errorResponse: { error: 'use_dpop_nonce' } })
      expect(requests).toHaveLength(1)
    })

    test.each([
      { errors: ['nonce', 'challenge', 'nonce'], expectedError: 'use_dpop_nonce' },
      { errors: ['nonce', 'challenge', 'challenge'], expectedError: 'use_attestation_challenge' },
      { errors: ['challenge', 'nonce', 'nonce'], expectedError: 'use_dpop_nonce' },
      { errors: ['challenge', 'nonce', 'challenge'], expectedError: 'use_attestation_challenge' },
    ])('retries each error at most once ($errors)', async ({ errors, expectedError }) => {
      const requests = mockEndpoint(endpoint, [
        ...errors.map((error, index) =>
          error === 'nonce' ? useDpopNonce(`nonce-${index}`) : useAttestationChallenge(`challenge-${index}`)
        ),
        success(),
      ])

      await expect(send(createClient(), dpop)).rejects.toMatchObject({ errorResponse: { error: expectedError } })
      expect(requests).toHaveLength(3)
    })

    // Attestation-Based Client Authentication draft 12 Section 5.2: only the DPoP nonce is used in combined mode
    test('attest_jwt_client_auth_dpop keeps the DPoP nonce of the retry', async () => {
      const requests = mockEndpoint(endpoint, [useDpopNonce('nonce-1'), success()])

      await send(createClient(createDpopClientAuthentication('static-challenge')), dpop)

      expect(requests).toEqual([{ nonce: 'static-challenge' }, { nonce: 'nonce-1' }])
    })

    test('attest_jwt_client_auth_dpop prefers the DPoP nonce over a challenge in the same error', async () => {
      const requests = mockEndpoint(endpoint, [
        useDpopNonce('nonce-1', { [oauthClientAttestationChallengeHeader]: 'challenge-1' }),
        success(),
      ])

      await send(createClient(createDpopClientAuthentication()), dpop)

      expect(requests).toEqual([{}, { nonce: 'nonce-1' }])
    })

    test('attest_jwt_client_auth_dpop prefers the DPoP nonce over an earlier challenge', async () => {
      const requests = mockEndpoint(endpoint, [
        useAttestationChallenge('challenge-1'),
        useDpopNonce('nonce-1'),
        success(),
      ])

      await send(createClient(createDpopClientAuthentication()), dpop)

      expect(requests).toEqual([{}, { nonce: 'challenge-1' }, { nonce: 'nonce-1' }])
    })
  })

  test('attest_jwt_client_auth_dpop keeps the DPoP nonce of a token request retry', async () => {
    const requests = mockEndpoint(authorizationServerMetadata.token_endpoint, [
      useDpopNonce('nonce-1'),
      HttpResponse.json(
        { access_token: 'token', token_type: 'DPoP' },
        { headers: { 'Content-Type': CommonMediaTypes.Json } }
      ),
    ])

    await createClient(createDpopClientAuthentication()).retrieveAuthorizationCodeAccessToken({
      authorizationServerMetadata,
      authorizationCode: 'code',
      dpop,
    })

    expect(requests).toEqual([{}, { nonce: 'nonce-1' }])
  })

  test('initiateAuthorization uses the attestationChallenge option for both requests', async () => {
    const challengeRequests = mockEndpoint(authorizationChallengeEndpoint, [
      HttpResponse.json({ error: 'redirect_to_web' }, { status: 400 }),
    ])
    const parRequests = mockEndpoint(parEndpoint, [
      HttpResponse.json({ request_uri: 'urn:request', expires_in: 60 }, { status: 201 }),
    ])

    await createClient().initiateAuthorization({
      authorizationServerMetadata: {
        ...authorizationServerMetadata,
        authorization_challenge_endpoint: authorizationChallengeEndpoint,
        pushed_authorization_request_endpoint: parEndpoint,
      },
      clientId: 'wallet',
      attestationChallenge: 'challenge-0',
    })

    expect(challengeRequests).toEqual([{ challenge: 'challenge-0' }])
    expect(parRequests).toEqual([{ challenge: 'challenge-0' }])
  })

  test('initiateAuthorization returns the challenge of a redirect_to_web error with a request_uri', async () => {
    mockEndpoint(authorizationChallengeEndpoint, [
      HttpResponse.json(
        { error: 'redirect_to_web', request_uri: 'urn:request' },
        { status: 400, headers: { [oauthClientAttestationChallengeHeader]: 'next-challenge' } }
      ),
    ])

    await expect(
      createClient().initiateAuthorization({
        authorizationServerMetadata: {
          ...authorizationServerMetadata,
          authorization_challenge_endpoint: authorizationChallengeEndpoint,
        },
        clientId: 'wallet',
      })
    ).resolves.toMatchObject({ attestationChallenge: 'next-challenge' })
  })

  test.each([
    { name: 'keeps the challenge', parResponses: [], used: ['challenge-1'], returned: 'challenge-1' },
    {
      name: 'returns the challenge that replaced it',
      parResponses: [useAttestationChallenge('challenge-2')],
      used: ['challenge-1', 'challenge-2'],
      returned: 'challenge-2',
    },
  ])(
    'initiateAuthorization uses the challenge of a redirect_to_web error for PAR and $name',
    async ({ parResponses, used, returned }) => {
      mockEndpoint(authorizationChallengeEndpoint, [
        HttpResponse.json(
          { error: 'redirect_to_web' },
          { status: 400, headers: { [oauthClientAttestationChallengeHeader]: 'challenge-1' } }
        ),
      ])
      const requests = mockEndpoint(parEndpoint, [
        ...parResponses,
        HttpResponse.json({ request_uri: 'urn:request', expires_in: 60 }, { status: 201 }),
      ])

      await expect(
        createClient().initiateAuthorization({
          authorizationServerMetadata: {
            ...authorizationServerMetadata,
            authorization_challenge_endpoint: authorizationChallengeEndpoint,
            pushed_authorization_request_endpoint: parEndpoint,
          },
          clientId: 'wallet',
        })
      ).resolves.toMatchObject({ attestationChallenge: returned })
      expect(requests).toEqual(used.map((challenge) => ({ challenge })))
    }
  )
})
