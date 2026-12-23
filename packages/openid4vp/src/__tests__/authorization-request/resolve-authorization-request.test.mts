import { describe, expect, test } from 'vitest'
import { callbacks } from '../../../../oauth2/src/__tests__/util.mjs'
import { parseOpenid4vpAuthorizationRequest } from '../../authorization-request/parse-authorization-request-params.js'
import { resolveOpenid4vpAuthorizationRequest } from '../../authorization-request/resolve-authorization-request.js'

describe('Resolve Authorization Request', () => {
  // Fails the openid4vp schema, and must not fall through to the JAR schema
  const insecureRequest = {
    response_type: 'vp_token',
    response_mode: 'direct_post',
    client_id: 'redirect_uri:http://bank.example/cb',
    response_uri: 'http://bank.example/cb',
    nonce: 'nonce',
    dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }] },
  }

  test('rejects an unsigned request with an http response_uri', async () => {
    await expect(
      resolveOpenid4vpAuthorizationRequest({
        authorizationRequestPayload: insecureRequest,
        responseMode: { type: 'direct_post' },
        callbacks: { ...callbacks, verifyJws: () => Promise.reject(), decryptJwe: () => Promise.reject() },
      })
    ).rejects.toThrow('Invalid authorization request')
  })

  // OpenID4VP 1.0 Section 5.9.3
  describe('request without a response_uri', () => {
    const responseUri = 'https://verifier.example/response'
    const resolve = (params: Record<string, unknown>) =>
      resolveOpenid4vpAuthorizationRequest({
        authorizationRequestPayload: { ...insecureRequest, response_uri: undefined, ...params },
        responseMode: { type: 'direct_post' },
        callbacks: { ...callbacks, verifyJws: () => Promise.reject(), decryptJwe: () => Promise.reject() },
      })

    test.each([
      { response_mode: 'direct_post', client_id: `redirect_uri:${responseUri}` },
      { response_mode: 'direct_post.jwt', client_id: `redirect_uri:${responseUri}` },
      { response_mode: 'direct_post', client_id: responseUri, client_id_scheme: 'redirect_uri' },
    ])('takes it from the client_id: %o', async (params) => {
      await expect(resolve(params)).resolves.toMatchObject({
        authorizationRequestPayload: { response_uri: responseUri },
        client: { prefix: 'redirect_uri', redirectUri: responseUri },
      })
    })

    test.each([
      ['with an http url as client_id', { client_id: insecureRequest.client_id }],
      ['with a client_id that is not a url', { client_id: 'redirect_uri:verifier' }],
      ['with another client identifier prefix', { client_id: 'verifier' }],
      ['without a direct_post response_mode', { client_id: `redirect_uri:${responseUri}`, response_mode: undefined }],
    ])('rejects it %s', async (_description, params) => {
      await expect(resolve(params)).rejects.toMatchObject({
        errorResponse: {
          error: 'invalid_request',
          error_description: expect.stringContaining("Missing required 'redirect_uri' or 'response_uri'"),
        },
      })
    })
  })

  test('does not parse an unsigned request with an http response_uri as JAR', () => {
    expect(() => parseOpenid4vpAuthorizationRequest({ authorizationRequest: insecureRequest })).toThrow()
  })
})
