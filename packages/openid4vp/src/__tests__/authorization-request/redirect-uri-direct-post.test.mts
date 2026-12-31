import type { VerifyJwsCallback } from '@openid4vc/oauth2'
import { type Jwk, type JwsSigner, jwsHeaderFromSigner, signJwt } from '@owf/jose'
import * as jose from 'jose'
import { beforeAll, describe, expect, test, vi } from 'vitest'
import { callbacks, getSignJwsCallback } from '../../../../oauth2/src/__tests__/util.mjs'
import { resolveOpenid4vpAuthorizationRequest } from '../../authorization-request/resolve-authorization-request.js'
import { submitOpenid4vpAuthorizationResponse } from '../../authorization-response/submit-authorization-response.js'
import { validateOpenid4vpClientId } from '../../client-identifier-prefix/parse-client-identifier-prefix.js'

const ownUri = 'https://example.com'
const otherUri = 'https://other.example/response'
const responseModes = ['direct_post', 'direct_post.jwt'] as const

const request = {
  response_type: 'vp_token',
  nonce: 'nonce',
  dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }] },
} as const

const redirectUriNotAllowed = (responseMode: string) => ({
  error: 'invalid_request',
  error_description: `The 'redirect_uri' parameter MUST NOT be present when 'response_mode' is '${responseMode}'.`,
})

// OpenID4VP 1.0 Section 8.2, which also applies to direct_post.jwt (Section 8.3.1)
describe.each(responseModes)('redirect_uri with response_mode %s', (response_mode) => {
  let privateJwk: Jwk
  let publicJwk: Jwk
  beforeAll(async () => {
    const { privateKey, publicKey } = await jose.generateKeyPair('ES256', { extractable: true })
    privateJwk = (await jose.exportJWK(privateKey)) as Jwk
    publicJwk = (await jose.exportJWK(publicKey)) as Jwk
  })

  // Verifies with the key of the test, in place of the key in the certificate
  const verifyJws: VerifyJwsCallback = (signer, context) =>
    callbacks.verifyJws(signer.method === 'x5c' ? { method: 'jwk', alg: signer.alg, publicJwk } : signer, context)

  const resolve = (authorizationRequestPayload: { client_id: string } & Record<string, unknown>) =>
    resolveOpenid4vpAuthorizationRequest({
      authorizationRequestPayload,
      responseMode: { type: 'direct_post' },
      callbacks: {
        ...callbacks,
        verifyJws,
        getX509CertificateMetadata: () => ({ sanDnsNames: ['example.com'], sanUriNames: [ownUri] }),
      },
    })

  const sign = async (signer: JwsSigner, payload: Record<string, unknown>, header: Record<string, unknown>) =>
    (
      await signJwt({
        header: { ...jwsHeaderFromSigner(signer), ...header },
        payload: { exp: Math.floor(Date.now() / 1000) + 60, ...payload },
        signer,
        signJwsCallback:
          signer.method === 'x5c'
            ? (_signer, input) => getSignJwsCallback([privateJwk])({ method: 'jwk', alg: 'ES256', publicJwk }, input)
            : getSignJwsCallback([privateJwk]),
      })
    ).jwt

  const resolveX5cSigned = async (client_id: string, uris: { redirect_uri?: string; response_uri?: string }) =>
    resolve({
      client_id,
      request: await sign(
        { method: 'x5c', alg: 'ES256', x5c: ['MAA='] },
        { ...request, client_id, response_mode, ...uris },
        { typ: 'oauth-authz-req+jwt' }
      ),
    })

  test.each([undefined, ownUri])('is rejected in an unsigned request with response_uri %s', async (response_uri) => {
    await expect(
      resolve({ ...request, client_id: `redirect_uri:${ownUri}`, response_mode, redirect_uri: ownUri, response_uri })
    ).rejects.toMatchObject({ errorResponse: redirectUriNotAllowed(response_mode) })
  })

  describe.each(['x509_san_dns:example.com', `x509_san_uri:${ownUri}`])('signed request of %s', (clientId) => {
    test('is resolved with only its own response_uri', async () => {
      await expect(resolveX5cSigned(clientId, { response_uri: ownUri })).resolves.toMatchObject({
        client: { effective: clientId },
      })
    })

    // The error response is sent to the response_uri, so the client must not count as authenticated
    test('is rejected as not authenticated with its own redirect_uri and a foreign response_uri', async () => {
      await expect(resolveX5cSigned(clientId, { redirect_uri: ownUri, response_uri: otherUri })).rejects.toMatchObject({
        errorResponse: redirectUriNotAllowed(response_mode),
        isClientAuthenticated: false,
      })
    })

    test.each([
      { redirect_uri: ownUri, response_uri: otherUri },
      { redirect_uri: otherUri, response_uri: ownUri },
    ])('client identifier does not match %o', async (uris) => {
      await expect(
        validateOpenid4vpClientId({
          authorizationRequestPayload: { ...request, client_id: clientId, response_mode, ...uris },
          // @ts-expect-error only the signer is used
          jar: { signer: { method: 'x5c', x5c: ['MAA='] } },
          callbacks: {
            ...callbacks,
            getX509CertificateMetadata: () => ({ sanDnsNames: ['example.com'], sanUriNames: [ownUri] }),
          },
          version: 100,
        })
      ).rejects.toMatchObject({ errorResponse: { error: 'invalid_request' } })
    })
  })

  test('is rejected as not authenticated if only the redirect_uri is in the verifier attestation', async () => {
    const client_id = 'verifier_attestation:verifier.example'
    const signer = { method: 'jwk', alg: 'ES256', publicJwk } as const
    const jwt = await sign(
      signer,
      { iss: 'https://trust.example', sub: 'verifier.example', cnf: { jwk: publicJwk }, redirect_uris: [ownUri] },
      { typ: 'verifier-attestation+jwt' }
    )

    await expect(
      resolve({
        client_id,
        request: await sign(
          signer,
          { ...request, client_id, response_mode, redirect_uri: ownUri, response_uri: otherUri },
          { typ: 'oauth-authz-req+jwt', jwt }
        ),
      })
    ).rejects.toMatchObject({
      errorResponse: redirectUriNotAllowed(response_mode),
      isClientAuthenticated: false,
    })
  })
})

test('a direct_post.jwt response is not sent to the redirect_uri', async () => {
  const fetch = vi.fn()
  const authorizationRequestPayload = { response_uri: undefined, redirect_uri: otherUri }

  await expect(async () =>
    submitOpenid4vpAuthorizationResponse({
      authorizationRequestPayload,
      authorizationResponsePayload: { error: 'access_denied' },
      jarm: { responseJwt: 'jwt' },
      callbacks: { fetch },
    })
  ).rejects.toThrow("'response_uri' MUST be present")
  expect(fetch).not.toHaveBeenCalled()
})
