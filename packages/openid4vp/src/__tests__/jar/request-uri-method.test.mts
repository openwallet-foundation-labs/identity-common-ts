import { signJwt } from '@owf/jose'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import {
  getSignJwsCallback,
  parseXwwwFormUrlEncoded,
  callbacks as partialCallbacks,
  testAttester as verifier,
} from '../../../../oauth2/src/__tests__/util.mjs'
import {
  type ResolveOpenid4vpAuthorizationRequestOptions,
  resolveOpenid4vpAuthorizationRequest,
  validateOpenid4vpAuthorizationRequestPayload,
} from '../../index.js'

const server = setupServer()

const callbacks = {
  ...partialCallbacks,
  // msw replaces the global fetch when the server starts listening
  fetch: (...args: Parameters<typeof fetch>) => fetch(...args),
}

const requestUri = 'https://client.example.org/request/vapof4ql2i7m41m68uep'
// The example value of OpenID4VP 1.0 Section 5.10
const walletNonce = 'qPmxiNFCR3QTm19POc8u'
const metadata = {
  vp_formats_supported: { 'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] } },
  request_object_signing_alg_values_supported: ['ES256'],
}

const requestPayload = {
  client_id: 'verifier',
  response_type: 'vp_token',
  response_mode: 'direct_post',
  response_uri: 'https://client.example.org/post',
  nonce: 'n-0S6_WzA2Mj',
  dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }] },
} as const

const createRequestObject = async (additionalPayload: Record<string, unknown> = {}) => {
  const { jwt } = await signJwt({
    header: { typ: 'oauth-authz-req+jwt', kid: verifier.signer.kid },
    payload: { ...requestPayload, exp: Math.floor(Date.now() / 1000) + 60, ...additionalPayload },
    signer: verifier.signer,
    signJwsCallback: getSignJwsCallback([verifier.privateJwk]),
  })
  return jwt
}

/** Serves the request object at the `request_uri`, and records the requests it gets. */
const serveRequestObject = (requestObject: string) => {
  const requests: Array<{ method: string; url: string; contentType: string | null; body: string }> = []
  server.use(
    http.all(requestUri, async ({ request }) => {
      requests.push({
        method: request.method,
        url: request.url,
        contentType: request.headers.get('Content-Type'),
        body: await request.text(),
      })
      return new HttpResponse(requestObject, { headers: { 'Content-Type': 'application/oauth-authz-req+jwt' } })
    })
  )
  return requests
}

const resolve = (
  params: Record<string, unknown>,
  wallet?: ResolveOpenid4vpAuthorizationRequestOptions['wallet']
): ReturnType<typeof resolveOpenid4vpAuthorizationRequest> =>
  resolveOpenid4vpAuthorizationRequest({
    authorizationRequestPayload: { client_id: requestPayload.client_id, ...params },
    wallet,
    callbacks,
    responseMode: { type: 'direct_post' },
  })

beforeAll(() => server.listen())
afterEach(() => server.resetHandlers())
afterAll(() => server.close())

// OpenID4VP 1.0 Section 5.10
describe('request_uri_method post', () => {
  const postParams = { request_uri: requestUri, request_uri_method: 'post' }

  test('sends wallet_metadata as one JSON parameter and the wallet_nonce', async () => {
    const requests = serveRequestObject(await createRequestObject({ wallet_nonce: walletNonce }))

    const resolved = await resolve(postParams, { metadata, expectedNonce: walletNonce })

    expect(resolved.authorizationRequestPayload).toMatchObject({ wallet_nonce: walletNonce })
    expect(requests).toEqual([
      {
        method: 'POST',
        url: requestUri,
        contentType: 'application/x-www-form-urlencoded',
        body: new URLSearchParams({
          wallet_metadata: JSON.stringify(metadata),
          wallet_nonce: walletNonce,
        }).toString(),
      },
    ])
  })

  test('sends the wallet_nonce without metadata', async () => {
    const requests = serveRequestObject(await createRequestObject({ wallet_nonce: walletNonce }))

    await resolve(postParams, { expectedNonce: walletNonce })

    expect(requests).toMatchObject([{ method: 'POST', body: `wallet_nonce=${walletNonce}` }])
  })

  test('sends the metadata without a nonce', async () => {
    const requests = serveRequestObject(await createRequestObject())

    await resolve(postParams, { metadata })

    expect(requests).toHaveLength(1)
    expect(parseXwwwFormUrlEncoded(requests[0].body)).toEqual({ wallet_metadata: JSON.stringify(metadata) })
  })

  test('sends an empty body without wallet options', async () => {
    const requests = serveRequestObject(await createRequestObject())

    await resolve(postParams)

    expect(requests).toMatchObject([{ method: 'POST', body: '' }])
  })

  test('leaves out request_object_signing_alg_values_supported for the redirect_uri prefix', async () => {
    const clientId = `redirect_uri:${requestPayload.response_uri}`
    const requests = serveRequestObject(await createRequestObject({ client_id: clientId, wallet_nonce: walletNonce }))

    // The prefix does not allow a signed request object
    await expect(
      resolve({ ...postParams, client_id: clientId }, { metadata, expectedNonce: walletNonce })
    ).rejects.toThrow()

    expect(requests).toHaveLength(1)
    expect(parseXwwwFormUrlEncoded(requests[0].body)).toEqual({
      wallet_metadata: JSON.stringify({ vp_formats_supported: metadata.vp_formats_supported }),
      wallet_nonce: walletNonce,
    })
  })

  test.each([
    ['missing', {}],
    ['wrong', { wallet_nonce: 'other-nonce' }],
  ])('rejects a request object with a %s wallet_nonce', async (_, additionalPayload) => {
    const requests = serveRequestObject(await createRequestObject(additionalPayload))

    // A wallet_nonce outside of the request object does not count
    await expect(
      resolve({ ...postParams, wallet_nonce: walletNonce }, { metadata, expectedNonce: walletNonce })
    ).rejects.toMatchObject({
      errorResponse: { error: 'invalid_request', error_description: expect.stringContaining('wallet_nonce') },
    })
    expect(requests).toHaveLength(1)
  })

  test('accepts a wallet_nonce in the request object when the wallet did not send one', async () => {
    serveRequestObject(await createRequestObject({ wallet_nonce: walletNonce }))

    await expect(resolve(postParams, { metadata })).resolves.toMatchObject({ jar: { sendBy: 'reference' } })
  })
})

// OpenID4VP 1.0 Section 5.1: without request_uri_method the request is a GET as in RFC 9101
describe.each([
  ['get', { request_uri: requestUri, request_uri_method: 'get' }],
  ['absent', { request_uri: requestUri }],
])('request_uri_method %s', (_, getParams) => {
  test.each([
    ['without', {}],
    ['with', { wallet_nonce: 'other-nonce' }],
  ])('sends no wallet options and accepts a request object %s wallet_nonce', async (_, additionalPayload) => {
    const requests = serveRequestObject(await createRequestObject(additionalPayload))

    await expect(resolve(getParams, { metadata, expectedNonce: walletNonce })).resolves.toMatchObject({
      jar: { sendBy: 'reference' },
    })
    expect(requests).toMatchObject([{ method: 'GET', url: requestUri, body: '' }])
  })
})

describe('wallet_nonce of a request passed by value', () => {
  test.each([
    ['missing', {}],
    ['wrong', { wallet_nonce: 'other-nonce' }],
  ])('rejects a %s wallet_nonce, as the wallet may have fetched the request object itself', async (_, payload) => {
    const request = await createRequestObject(payload)

    await expect(resolve({ request }, { expectedNonce: walletNonce })).rejects.toMatchObject({
      errorResponse: { error: 'invalid_request', error_description: expect.stringContaining('wallet_nonce') },
    })
  })

  test('accepts the expected wallet_nonce', async () => {
    const request = await createRequestObject({ wallet_nonce: walletNonce })

    await expect(resolve({ request }, { expectedNonce: walletNonce })).resolves.toMatchObject({
      jar: { sendBy: 'value' },
    })
  })
})

// OpenID4VP 1.0 Section 5.1: the values get and post are case-sensitive
describe('value of request_uri_method', () => {
  const validate = (request_uri_method: string) =>
    validateOpenid4vpAuthorizationRequestPayload({
      params: { ...requestPayload, request_uri: requestUri, request_uri_method },
    })

  test.each(['get', 'post'])('accepts %s in the authorization request payload', (method) => {
    expect(() => validate(method)).not.toThrow()
  })

  test.each(['GET', 'POST', 'put'])('rejects %s in the authorization request payload', (method) => {
    expect(() => validate(method)).toThrow(
      expect.objectContaining({ errorResponse: expect.objectContaining({ error: 'invalid_request_uri_method' }) })
    )
  })

  test.each(['GET', 'POST', 'put'])('rejects %s next to the request_uri without fetching it', async (method) => {
    const requests = serveRequestObject(await createRequestObject())

    await expect(resolve({ request_uri: requestUri, request_uri_method: method })).rejects.toMatchObject({
      errorResponse: { error: 'invalid_request_uri_method' },
    })
    expect(requests).toEqual([])
  })
})
