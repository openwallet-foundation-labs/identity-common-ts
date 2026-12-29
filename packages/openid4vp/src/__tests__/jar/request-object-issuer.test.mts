import type { Jwk } from '@owf/jose'
import * as jose from 'jose'
import { beforeAll, describe, expect, test } from 'vitest'
import { callbacks, getVerifyJwsCallback } from '../../../../oauth2/src/__tests__/util.mjs'
import { resolveOpenid4vpAuthorizationRequest } from '../../authorization-request/resolve-authorization-request.js'

const createClient = async () => {
  const { privateKey, publicKey } = await jose.generateKeyPair('ES256', { extractable: true })
  const publicJwk = { ...((await jose.exportJWK(publicKey)) as Jwk), kid: 'verifier-key' }
  return { privateKey, publicJwk, did: `did:jwk:${jose.base64url.encode(JSON.stringify(publicJwk))}` }
}

// OpenID4VP 1.0 Section 5: the iss claim may be present in the request object, but the wallet must ignore it
describe('iss claim of a request object', () => {
  let verifier: Awaited<ReturnType<typeof createClient>>
  let other: Awaited<ReturnType<typeof createClient>>
  beforeAll(async () => {
    ;[verifier, other] = await Promise.all([createClient(), createClient()])
  })

  const resolve = async (client_id: string, kid: string, iss?: string, signedBy = verifier) => {
    const request = await new jose.SignJWT({
      client_id,
      iss,
      response_type: 'vp_token',
      response_mode: 'direct_post',
      response_uri: 'https://verifier.example/response',
      nonce: 'nonce',
      dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }] },
    })
      .setProtectedHeader({ alg: 'ES256', typ: 'oauth-authz-req+jwt', kid })
      .sign(signedBy.privateKey)

    return resolveOpenid4vpAuthorizationRequest({
      authorizationRequestPayload: { client_id, request },
      responseMode: { type: 'direct_post' },
      callbacks: { ...callbacks, verifyJws: getVerifyJwsCallback({ publicJwks: [verifier.publicJwk] }) },
    })
  }

  test.each([
    ['no iss', () => undefined],
    ['the client_id as iss', () => `decentralized_identifier:${verifier.did}`],
    ['a url as iss', () => 'https://verifier.example'],
    ['another did as iss', () => other.did],
  ])('accepts a request signed by a did with %s', async (_description, iss) => {
    const clientId = `decentralized_identifier:${verifier.did}`
    const client = { prefix: 'decentralized_identifier', didUrl: `${verifier.did}#0` }

    await expect(resolve(clientId, `${verifier.did}#0`, iss())).resolves.toMatchObject({ client })
    // A relative kid belongs to the did of the client_id
    await expect(resolve(clientId, '#0', iss())).resolves.toMatchObject({ client })
  })

  test('accepts a request of a pre-registered client with a did as iss', async () => {
    await expect(resolve('bank-verifier', 'verifier-key', verifier.did)).resolves.toMatchObject({
      client: { prefix: 'pre-registered' },
    })
  })

  test('rejects a request signed by another did than the client_id, whatever the iss', async () => {
    for (const iss of [undefined, verifier.did, other.did]) {
      await expect(
        resolve(`decentralized_identifier:${verifier.did}`, `${other.did}#0`, iss, other)
      ).rejects.toMatchObject({
        isClientAuthenticated: false,
        errorResponse: {
          error_description: expect.stringContaining('must be signed by the same DID as the client identifier'),
        },
      })
    }
  })
})
