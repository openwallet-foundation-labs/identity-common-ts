import {
  type AuthorizationServerMetadata,
  type ClientAuthenticationVerificationOptions,
  clientAuthenticationClientAttestationJwt,
  clientAuthenticationClientSecretBasic,
  clientAuthenticationClientSecretPost,
  createClientAttestationJwt,
  createDpopHeadersForRequest,
  type RequestDpopOptions,
  SupportedClientAuthenticationMethod,
} from '@openid4vc/oauth2'
import { calculateJwkThumbprint, type Jwk } from '@owf/jose'
import * as jose from 'jose'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { callbacks, getSignJwsCallback, testAttester } from '../../../../oauth2/src/__tests__/util.mjs'
import {
  type InteractiveAuthorizationFollowUpRequest,
  Openid4vciClient,
  Openid4vciIssuer,
  type VerifyInteractiveAuthorizationFollowUpRequestOptions,
} from '../../index.js'

const server = setupServer()
const endpoint = 'https://example.com/interactive-authorization'
const authorizationServerMetadata: AuthorizationServerMetadata = {
  issuer: 'https://example.com',
  token_endpoint: 'https://example.com/token',
  interactive_authorization_endpoint: endpoint,
}
const followUpRequest: InteractiveAuthorizationFollowUpRequest = {
  auth_session: 'session-123',
  openid4vp_response: '{}',
}

async function createWallet(clientId = 'wallet') {
  const { publicKey, privateKey } = await jose.generateKeyPair('ES256', { extractable: true })
  const publicJwk = (await jose.exportJWK(publicKey)) as Jwk
  const signJws = getSignJwsCallback([(await jose.exportJWK(privateKey)) as Jwk])
  const clientAttestationJwt = await createClientAttestationJwt({
    callbacks: { signJws },
    clientId,
    confirmation: { jwk: publicJwk },
    expiresAt: new Date(Date.now() + 3600 * 1000),
    signer: testAttester.signer,
  })
  const dpop: RequestDpopOptions = { signer: { method: 'jwk', alg: 'ES256', publicJwk } }

  return {
    dpop,
    signJws,
    thumbprint: await calculateJwkThumbprint({
      jwk: publicJwk,
      hashAlgorithm: 'sha-256',
      hashCallback: callbacks.hash,
    }),
    client: new Openid4vciClient({
      callbacks: {
        ...callbacks,
        fetch,
        signJws,
        clientAuthentication: clientAuthenticationClientAttestationJwt({
          clientAttestationJwt,
          callbacks: { signJws, generateRandom: callbacks.generateRandom },
        }),
      },
    }),
  }
}

type Wallet = Awaited<ReturnType<typeof createWallet>>
type VerifyOptions = Partial<
  Pick<VerifyInteractiveAuthorizationFollowUpRequestOptions, 'expectedClientId' | 'interactiveAuthorizationRequest'>
> & {
  clientAuthentication?: Partial<Omit<ClientAuthenticationVerificationOptions, 'expectedClientId'>>
  dpop?: VerifyInteractiveAuthorizationFollowUpRequestOptions['dpop']
}

const issuer = new Openid4vciIssuer({ callbacks: { ...callbacks, signJws: getSignJwsCallback([]) } })

/** Parses a request as the server does. */
async function parse(request: Request) {
  const requestLike = { url: request.url, method: 'POST' as const, headers: request.headers }
  const parsed = await issuer.parseInteractiveAuthorizationRequest({
    request: requestLike,
    interactiveAuthorizationRequest: Object.fromEntries(new URLSearchParams(await request.text())),
  })
  return { parsed, requestLike }
}

/** Sends a follow-up request with the client of the wallet, and returns the request that the server received. */
async function sendFollowUp(wallet: Wallet, options: { dpop?: RequestDpopOptions } = {}) {
  let received: Request | undefined
  server.use(
    http.post(endpoint, ({ request }) => {
      received = request.clone()
      return HttpResponse.json({ status: 'ok', code: 'code' })
    })
  )
  await wallet.client.sendInteractiveAuthorizationRequest({
    authorizationServerMetadata,
    request: followUpRequest,
    ...options,
  })
  if (!received) throw new Error('No request received')
  return received
}

async function verifyFollowUp(request: Request, options: VerifyOptions = {}) {
  const { parsed, requestLike } = await parse(request)
  if (parsed.type !== 'FollowUp') throw new Error('Expected a follow-up request')

  return issuer.verifyInteractiveAuthorizationFollowUpRequest({
    interactiveAuthorizationRequest: parsed.interactiveAuthorizationRequest,
    request: requestLike,
    authorizationServerMetadata,
    expectedClientId: 'wallet',
    ...options,
    clientAuthentication: {
      allowedMethods: [SupportedClientAuthenticationMethod.ClientAttestationJwt],
      ...options.clientAuthentication,
      ...parsed.clientAuthentication,
    },
    dpop: { ...parsed.dpop, ...options.dpop },
  })
}

// OpenID4VCI 1.1 Section 6.1: the wallet attestation is included in the initial and in the follow-up requests
describe('Interactive authorization client authentication', () => {
  beforeAll(() => server.listen())
  afterEach(() => server.resetHandlers())
  afterAll(() => server.close())

  test('authenticates the client in the initial request', async () => {
    const { client } = await createWallet()
    let headers: Headers | undefined
    server.use(
      http.post(endpoint, ({ request }) => {
        headers = request.headers
        return HttpResponse.json({ status: 'ok', code: 'code' })
      })
    )

    await client.sendInteractiveAuthorizationRequest({
      authorizationServerMetadata,
      request: { response_type: 'code', client_id: 'wallet', interaction_types_supported: 'openid4vp_presentation' },
    })

    expect(headers?.get('OAuth-Client-Attestation')).toBeTruthy()
    expect(headers?.get('OAuth-Client-Attestation-PoP')).toBeTruthy()
  })

  test('verifies a follow-up request bound to the keys of the session', async () => {
    const wallet = await createWallet()
    const request = await sendFollowUp(wallet, { dpop: wallet.dpop })

    const result = await verifyFollowUp(request, {
      clientAuthentication: { expectedConfirmationJwkThumbprint: wallet.thumbprint },
      dpop: { expectedJwkThumbprint: wallet.thumbprint },
    })

    expect(result.clientAuthentication?.clientAttestation?.payload.sub).toBe('wallet')
    expect(result.dpop?.jwkThumbprint).toBe(wallet.thumbprint)
  })

  test('retries a follow-up request with the attestation challenge and the DPoP nonce of the server', async () => {
    const wallet = await createWallet()
    const received: { challenge?: unknown; nonce?: unknown }[] = []
    const errors = [
      HttpResponse.json(
        { error: 'use_attestation_challenge' },
        { status: 400, headers: { 'OAuth-Client-Attestation-Challenge': 'challenge-1' } }
      ),
      HttpResponse.json({ error: 'use_dpop_nonce' }, { status: 400, headers: { 'DPoP-Nonce': 'nonce-1' } }),
    ]
    server.use(
      http.post(endpoint, ({ request }) => {
        received.push({
          challenge: jose.decodeJwt(request.headers.get('OAuth-Client-Attestation-PoP') ?? '').challenge,
          nonce: jose.decodeJwt(request.headers.get('DPoP') ?? '').nonce,
        })
        return (
          errors[received.length - 1] ??
          HttpResponse.json(
            { status: 'ok', code: 'code' },
            { headers: { 'OAuth-Client-Attestation-Challenge': 'challenge-2' } }
          )
        )
      })
    )

    const result = await wallet.client.sendInteractiveAuthorizationRequest({
      authorizationServerMetadata,
      request: followUpRequest,
      dpop: wallet.dpop,
      attestationChallenge: 'challenge-0',
    })

    expect(received).toEqual([
      { challenge: 'challenge-0', nonce: undefined },
      { challenge: 'challenge-1', nonce: undefined },
      { challenge: 'challenge-1', nonce: 'nonce-1' },
    ])
    expect(result.attestationChallenge).toBe('challenge-2')
  })

  test('rejects a follow-up request without the required client attestation', async () => {
    const request = new Request(endpoint, {
      method: 'POST',
      body: new URLSearchParams({ auth_session: 'session-123' }),
    })

    await expect(verifyFollowUp(request)).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
  })

  test('rejects a follow-up request with malformed client attestation headers', async () => {
    const request = new Request(endpoint, {
      method: 'POST',
      headers: { 'OAuth-Client-Attestation': 'invalid', 'OAuth-Client-Attestation-PoP': 'invalid' },
      body: new URLSearchParams({ auth_session: 'session-123' }),
    })

    await expect(parse(request)).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
  })

  test('rejects a client attestation of another client', async () => {
    const request = await sendFollowUp(await createWallet('other-wallet'))

    await expect(verifyFollowUp(request)).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
  })

  test('rejects a client attestation with another client instance key', async () => {
    const wallet = await createWallet()
    const request = await sendFollowUp(await createWallet())

    await expect(
      verifyFollowUp(request, { clientAuthentication: { expectedConfirmationJwkThumbprint: wallet.thumbprint } })
    ).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
  })

  test('rejects a client_id of another client', async () => {
    const request = await sendFollowUp(await createWallet())

    await expect(
      verifyFollowUp(request, { interactiveAuthorizationRequest: { ...followUpRequest, client_id: 'other-wallet' } })
    ).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
  })

  // OpenID4VCI 1.1 Section 6.2.1: the auth_session is associated with the DPoP public key
  test('rejects a missing DPoP proof when the session is bound to a DPoP key', async () => {
    const wallet = await createWallet()
    const request = await sendFollowUp(wallet)

    await expect(verifyFollowUp(request, { dpop: { expectedJwkThumbprint: wallet.thumbprint } })).rejects.toMatchObject(
      { errorResponse: { error: 'invalid_dpop_proof' } }
    )
  })

  test('rejects a DPoP proof with another key than the session', async () => {
    const wallet = await createWallet()
    const other = await createWallet()
    const request = await sendFollowUp(wallet)
    const dpopHeaders = await createDpopHeadersForRequest({
      request: { url: endpoint, method: 'POST' },
      signer: other.dpop.signer,
      callbacks: { ...callbacks, signJws: other.signJws },
    })
    request.headers.set('DPoP', dpopHeaders.DPoP)

    await expect(verifyFollowUp(request, { dpop: { expectedJwkThumbprint: wallet.thumbprint } })).rejects.toMatchObject(
      { errorResponse: { error: 'invalid_dpop_proof' } }
    )
  })

  test.each([
    { method: SupportedClientAuthenticationMethod.ClientSecretBasic, create: clientAuthenticationClientSecretBasic },
    { method: SupportedClientAuthenticationMethod.ClientSecretPost, create: clientAuthenticationClientSecretPost },
  ])('authenticates a client with $method in the initial and the follow-up request', async ({ method, create }) => {
    const client = new Openid4vciClient({
      callbacks: {
        ...callbacks,
        fetch,
        signJws: getSignJwsCallback([]),
        clientAuthentication: create({ clientId: 'wallet', clientSecret: 'secret' }),
      },
    })
    const received: Request[] = []
    server.use(
      http.post(endpoint, ({ request }) => {
        received.push(request.clone())
        return HttpResponse.json({ status: 'ok', code: 'code' })
      })
    )
    await client.sendInteractiveAuthorizationRequest({
      authorizationServerMetadata,
      request: { response_type: 'code', client_id: 'wallet', interaction_types_supported: 'openid4vp_presentation' },
    })
    await client.sendInteractiveAuthorizationRequest({ authorizationServerMetadata, request: followUpRequest })

    const verification = (secret: string) => ({
      allowedMethods: [method],
      verifyClientSecret: ({ clientSecret }: { clientSecret: string }) => clientSecret === secret,
    })

    const initial = await parse(received[0])
    if (initial.parsed.type !== 'Initial') throw new Error('Expected an initial request')
    await expect(
      issuer.verifyInteractiveAuthorizationInitialRequest({
        interactiveAuthorizationRequest: initial.parsed.interactiveAuthorizationRequest,
        request: initial.requestLike,
        authorizationServerMetadata,
        clientAuthentication: { ...initial.parsed.clientAuthentication, ...verification('secret') },
      })
    ).resolves.toMatchObject({ clientAuthentication: { method, clientId: 'wallet' } })

    await expect(
      verifyFollowUp(received[1].clone(), { clientAuthentication: verification('secret') })
    ).resolves.toMatchObject({ clientAuthentication: { method, clientId: 'wallet' } })
    await expect(
      verifyFollowUp(received[1].clone(), { clientAuthentication: verification('other') })
    ).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
    await expect(
      verifyFollowUp(received[1].clone(), {
        expectedClientId: 'other-wallet',
        clientAuthentication: verification('secret'),
      })
    ).rejects.toMatchObject({ errorResponse: { error: 'invalid_client' } })
  })
})
