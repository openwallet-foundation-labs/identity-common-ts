import type { Jwk, JwsSigner } from '@owf/jose'
import * as jose from 'jose'
import { describe, expect, test, vi } from 'vitest'
import type { VerifyAuthorizationEndpointRequestOptions } from '../../authorization-request/verify-authorization-endpoint-request'
import { Oauth2AuthorizationEndpointError } from '../../error/Oauth2AuthorizationEndpointError'
import { Oauth2ServerErrorResponseError } from '../../error/Oauth2ServerErrorResponseError'
import { createJarAuthorizationRequest } from '../../jar/create-jar-authorization-request'
import type { AuthorizationServerMetadata } from '../../metadata/authorization-server/z-authorization-server-metadata'
import { Oauth2AuthorizationServer } from '../../Oauth2AuthorizationServer'
import { callbacks, getSignJwsCallback } from '../util.mjs'

const authorizationServerMetadata = {
  issuer: 'https://server.example.com',
  token_endpoint: 'https://server.example.com/token',
  response_types_supported: ['code'],
} satisfies AuthorizationServerMetadata

const redirectUri = 'https://client.example.com/cb'
const requestUri = 'urn:ietf:params:oauth:request_uri:6esc_11ACC5bwc014ltc14eY22c'
const authorizationRequest = {
  response_type: 'code',
  client_id: 's6BhdRkqt3',
  state: 'xyz',
  redirect_uri: redirectUri,
}

const { publicKey, privateKey } = await jose.generateKeyPair('ES256', { extractable: true })
const privateJwk = (await jose.exportJWK(privateKey)) as Jwk
const signer: JwsSigner = { method: 'jwk', alg: 'ES256', publicJwk: (await jose.exportJWK(publicKey)) as Jwk }

const createRequestObject = async (payload: Record<string, unknown>, now?: Date) =>
  (
    await createJarAuthorizationRequest({
      authorizationRequestPayload: payload,
      jwtSigner: signer,
      expiresInSeconds: 60,
      now,
      callbacks: { signJws: getSignJwsCallback([privateJwk]), encryptJwe: callbacks.encryptJwe },
    })
  ).authorizationRequestJwt

const fetch = vi.fn()
const server = new Oauth2AuthorizationServer({
  callbacks: { ...callbacks, fetch, signJws: getSignJwsCallback([privateJwk]) },
})

type Query = string | Record<string, string> | [string, string][]
const parse = (query: Query) =>
  server.parseAuthorizationEndpointRequest({
    url: `https://server.example.com/authorize?${new URLSearchParams(query)}`,
  })

const parseError = (query: Query): Oauth2ServerErrorResponseError => {
  try {
    parse(query)
  } catch (error) {
    expect(error).toBeInstanceOf(Oauth2ServerErrorResponseError)
    return error as Oauth2ServerErrorResponseError
  }
  throw new Error('Expected the request to be rejected')
}

const verify = (options: Partial<Omit<VerifyAuthorizationEndpointRequestOptions, 'callbacks'>>) =>
  server.verifyAuthorizationEndpointRequest({
    authorizationServerMetadata,
    authorizationRequest,
    allowedRedirectUris: [redirectUri],
    ...options,
  })

const verifyError = (options: Parameters<typeof verify>[0]) =>
  verify(options).then(
    () => expect.fail('Expected the request to be rejected'),
    (error) => error
  )

describe('parseAuthorizationEndpointRequest', () => {
  test('parses the request of RFC 6749 Section 4.1.1', () => {
    expect(
      server.parseAuthorizationEndpointRequest({
        url: 'https://server.example.com/authorize?response_type=code&client_id=s6BhdRkqt3&state=xyz&redirect_uri=https%3A%2F%2Fclient%2Eexample%2Ecom%2Fcb',
      })
    ).toEqual({ type: 'parameters', authorizationRequest })
  })

  // RFC 6749 Section 3.1
  test('treats a parameter without a value as omitted', () => {
    expect(parse('response_type=code&client_id=x&redirect_uri=&scope=&state&request=&request_uri=&resource=')).toEqual({
      type: 'parameters',
      authorizationRequest: { response_type: 'code', client_id: 'x' },
    })
  })

  // RFC 8707 Section 2
  test('allows more than one resource', () => {
    const resources = ['https://a.example.com/', 'https://b.example.com/']
    const base = 'response_type=code&client_id=x'

    expect(parse(`${base}&resource=${resources[0]}&resource=${resources[1]}`)).toMatchObject({
      authorizationRequest: { resource: resources },
    })
    expect(parse(`${base}&resource=${resources[0]}&resource=`)).toMatchObject({
      authorizationRequest: { resource: resources[0] },
    })
    expect(parseError(`${base}&resource=${resources[0]}&resource=foo`).errorResponse.error).toBe('invalid_request')
  })

  // RFC 6749 Section 3.1
  test.each(['scope=a&scope=b', 'scope=a&scope=', 'unknown=a&unknown=a'])(
    'rejects the repeated parameter in %s',
    (query) => {
      const error = parseError(`${new URLSearchParams(authorizationRequest)}&${query}`)
      expect(error.errorResponse).toEqual({
        error: 'invalid_request',
        error_description: 'A parameter must not be included more than once in the authorization request.',
      })
      expect(error).toMatchObject({
        unverifiedRequest: { client_id: 's6BhdRkqt3', redirect_uri: redirectUri, state: 'xyz' },
      })
    }
  )

  // RFC 6749 Section 4.1.2.1
  test.each([
    ['a missing client_id', `response_type=code&redirect_uri=${redirectUri}`],
    ['an invalid redirect_uri', 'client_id=x&redirect_uri=foo'],
    ['a repeated client_id', `response_type=code&client_id=x&client_id=y&redirect_uri=${redirectUri}`],
    [
      'a repeated redirect_uri',
      `response_type=code&client_id=x&redirect_uri=${redirectUri}&redirect_uri=https://evil.example`,
    ],
    ['a repeated request', `client_id=x&redirect_uri=${redirectUri}&request=a&request=b`],
    [
      'a repeated parameter next to a request_uri',
      `client_id=x&redirect_uri=${redirectUri}&request_uri=${requestUri}&a=1&a=2`,
    ],
  ])('does not allow a redirect for %s', (_, query) => {
    const error = parseError(query)
    expect(error).not.toBeInstanceOf(Oauth2AuthorizationEndpointError)
    expect(error.errorResponse.error).toBe('invalid_request')
  })

  test('returns the unverified redirect_uri for another invalid request, but not as redirectUri', () => {
    const error = parseError({ client_id: 'x', redirect_uri: redirectUri, state: 'xyz' })
    expect(error).toBeInstanceOf(Oauth2AuthorizationEndpointError)
    expect(error).toMatchObject({
      errorResponse: { error: 'invalid_request', error_description: 'Invalid authorization request.' },
      redirectUri: undefined,
      unverifiedRequest: { client_id: 'x', redirect_uri: redirectUri, state: 'xyz' },
    })
  })

  // RFC 9126 Section 4
  test('parses the request_uri of a pushed authorization request', () => {
    expect(parse({ client_id: 's6BhdRkqt3', request_uri: requestUri, scope: 'ignored' })).toEqual({
      type: 'pushed',
      pushedAuthorizationRequest: { client_id: 's6BhdRkqt3', request_uri: requestUri },
    })
    expect(parseError({ request_uri: requestUri }).errorResponse.error).toBe('invalid_request')
  })

  test.each(['https://attacker.example.com/request.jwt', 'http://169.254.169.254/', 'foo'])(
    "rejects the request_uri '%s' without fetching it",
    (request_uri) => {
      const error = parseError({ ...authorizationRequest, request_uri })
      expect(error).not.toBeInstanceOf(Oauth2AuthorizationEndpointError)
      expect(error.errorResponse.error).toBe('request_uri_not_supported')
      expect(fetch).not.toHaveBeenCalled()
    }
  )

  // RFC 9101 Section 5
  test('rejects a request with both request and request_uri', () => {
    expect(parseError({ client_id: 'x', request: 'a', request_uri: requestUri }).errorResponse.error).toBe(
      'invalid_request'
    )
  })

  // RFC 9101 Section 6.3
  test('only uses the parameters of a request object', async () => {
    const resource = ['https://a.example.com/', 'https://b.example.com/']
    const request = await createRequestObject({ ...authorizationRequest, resource })
    const parsed = parse({
      client_id: 's6BhdRkqt3',
      request,
      scope: 'query',
      redirect_uri: 'https://attacker.example.com/cb',
    })

    expect(parsed).toMatchObject({
      type: 'request_object',
      authorizationRequest: { ...authorizationRequest, resource },
      authorizationRequestJwt: request,
    })
    expect(parsed).not.toHaveProperty('authorizationRequest.scope')
  })

  // RFC 9101 Section 6.3
  test.each([undefined, 'other'])('rejects a request object if the client_id of the query is %s', async (client_id) => {
    const request = await createRequestObject(authorizationRequest)
    const error = parseError({ request, ...(client_id && { client_id }) })
    expect(error).not.toBeInstanceOf(Oauth2AuthorizationEndpointError)
    expect(error.errorResponse.error).toBe('invalid_request')
  })

  test('rejects a request that is not a JWT, without using the redirect_uri of the query', () => {
    const error = parseError({ ...authorizationRequest, request: 'foo' })
    expect(error).not.toBeInstanceOf(Oauth2AuthorizationEndpointError)
    expect(error.errorResponse.error).toBe('invalid_request_object')
  })

  // RFC 9101 Section 4: request and request_uri must not be included in a request object
  test.each([{ request: 'a' }, { request_uri: requestUri }, { response_type: undefined }])(
    'rejects a request object with %o',
    async (payload) => {
      const request = await createRequestObject({ ...authorizationRequest, ...payload })
      expect(parseError({ client_id: 's6BhdRkqt3', request })).toMatchObject({
        errorResponse: { error: 'invalid_request_object' },
        unverifiedRequest: { client_id: 's6BhdRkqt3', redirect_uri: redirectUri, state: 'xyz' },
      })
    }
  )
})

describe('verifyAuthorizationEndpointRequest', () => {
  test('verifies a request with parameters', async () => {
    await expect(verify({})).resolves.toEqual({ redirectUri })
  })

  // RFC 6749 Section 3.1.2.3
  test('returns the registered redirect URI if it is left out', async () => {
    await expect(verify({ authorizationRequest: { client_id: 'x' } })).resolves.toEqual({ redirectUri })
  })

  // RFC 6749 Section 4.1.2.1
  test.each([
    ['is not registered', 'https://attacker.example.com/cb', [redirectUri]],
    ['is left out with several registered', undefined, [redirectUri, 'https://client.example.com/cb2']],
    ['is left out with none registered', undefined, []],
  ])('does not allow a redirect if the redirect_uri %s', async (_, redirect_uri, allowedRedirectUris) => {
    const error = await verifyError({
      // The response_type is not supported either, which on its own would be sent to the redirect_uri
      authorizationRequest: { ...authorizationRequest, response_type: 'token', redirect_uri },
      allowedRedirectUris,
    })
    expect(error).toBeInstanceOf(Oauth2ServerErrorResponseError)
    expect(error).not.toBeInstanceOf(Oauth2AuthorizationEndpointError)
    expect(error.errorResponse.error).toBe('invalid_request')
  })

  test('allows a redirect for an unsupported response_type', async () => {
    const error = await verifyError({ authorizationRequest: { ...authorizationRequest, response_type: 'token' } })
    expect(error).toBeInstanceOf(Oauth2AuthorizationEndpointError)
    expect(error).toMatchObject({
      errorResponse: { error: 'unsupported_response_type' },
      redirectUri,
      state: 'xyz',
    })
  })

  test('verifies a request object', async () => {
    const jwt = await createRequestObject(authorizationRequest)
    const { redirectUri: verifiedRedirectUri, jar } = await verify({ authorizationRequestJwt: { jwt, signer } })
    expect(verifiedRedirectUri).toBe(redirectUri)
    expect(jar?.authorizationRequestPayload).toMatchObject(authorizationRequest)
  })

  // RFC 9101 Section 6.2
  test('rejects a request object with an invalid signature or that is expired', async () => {
    const valid = await createRequestObject(authorizationRequest)
    const other = await createRequestObject({ ...authorizationRequest, scope: 'other' })
    const tampered = [...valid.split('.').slice(0, 2), other.split('.')[2]].join('.')
    const expired = await createRequestObject(authorizationRequest, new Date('2024-01-01'))

    for (const jwt of [tampered, expired]) {
      const error = await verifyError({ authorizationRequestJwt: { jwt, signer } })
      expect(error).toBeInstanceOf(Oauth2AuthorizationEndpointError)
      expect(error).toMatchObject({ errorResponse: { error: 'invalid_request_object' }, redirectUri, state: 'xyz' })
    }
  })

  test('does not report a wrong option as an error of the request', async () => {
    const jwt = await createRequestObject(authorizationRequest)
    const error = await verifyError({ authorizationRequestJwt: { jwt, signer }, allowedSkewInSeconds: -1 })
    expect(error).not.toBeInstanceOf(Oauth2ServerErrorResponseError)
  })

  // RFC 9126 Section 2.2: the request_uri is bound to the client that pushed the request
  test('verifies the client of a pushed authorization request', async () => {
    const pushed = (client_id: string) => ({ pushedAuthorizationRequest: { client_id, request_uri: requestUri } })
    await expect(verify(pushed('s6BhdRkqt3'))).resolves.toEqual({ redirectUri })

    const error = await verifyError(pushed('other'))
    expect(error).not.toBeInstanceOf(Oauth2AuthorizationEndpointError)
    expect(error.errorResponse.error).toBe('invalid_request')
  })
})
