import type { Jwk } from '@owf/jose'
import * as jose from 'jose'
import { beforeAll, describe, expect, test } from 'vitest'
import { verifyPreAuthorizedCodeAccessTokenRequest } from '../access-token/verify-access-token-request'
import { verifyAuthorizationRequest } from '../authorization-request/verify-authorization-request'
import { createDpopJwt, verifyDpopJwt } from '../dpop/dpop'
import type { AuthorizationServerMetadata } from '../metadata/authorization-server/z-authorization-server-metadata'
import { preAuthorizedCodeGrantIdentifier } from '../z-grant-type'
import { callbacks, getSignJwsCallback } from './util.mjs'

const request = { method: 'POST' as const, url: 'https://server.com/token', headers: new Headers() }

const metadata = (dpopSigningAlgs?: string[]) =>
  ({
    issuer: 'https://server.com',
    token_endpoint: 'https://server.com/token',
    dpop_signing_alg_values_supported: dpopSigningAlgs,
  }) as AuthorizationServerMetadata

describe('DPoP signing alg from the authorization server metadata', () => {
  let dpopJwt: string

  beforeAll(async () => {
    const { publicKey, privateKey } = await jose.generateKeyPair('ES256', { extractable: true })
    dpopJwt = await createDpopJwt({
      callbacks: { ...callbacks, signJws: getSignJwsCallback([(await jose.exportJWK(privateKey)) as Jwk]) },
      request,
      signer: { method: 'jwk', alg: 'ES256', publicJwk: (await jose.exportJWK(publicKey)) as Jwk },
    })
  })

  const verifyTokenRequest = (
    authorizationServerMetadata: AuthorizationServerMetadata,
    allowedSigningAlgs?: string[]
  ) =>
    verifyPreAuthorizedCodeAccessTokenRequest({
      authorizationServerMetadata,
      accessTokenRequest: { grant_type: preAuthorizedCodeGrantIdentifier, 'pre-authorized_code': 'code' },
      grant: { grantType: preAuthorizedCodeGrantIdentifier, preAuthorizedCode: 'code' },
      expectedPreAuthorizedCode: 'code',
      dpop: { jwt: dpopJwt, allowedSigningAlgs },
      request,
      callbacks,
    })

  const verifyParRequest = (authorizationServerMetadata: AuthorizationServerMetadata) =>
    verifyAuthorizationRequest({
      authorizationServerMetadata,
      authorizationRequest: { client_id: 'wallet' },
      dpop: { jwt: dpopJwt },
      request,
      callbacks,
    })

  test('rejects a token request proof alg the metadata does not list', async () => {
    await expect(verifyTokenRequest(metadata(['EdDSA']))).rejects.toThrow(
      "dpop jwt uses alg value 'ES256' but allowed dpop signging alg values are EdDSA"
    )
    await expect(verifyTokenRequest(metadata(['ES256']))).resolves.toBeDefined()
  })

  test('rejects an authorization request proof alg the metadata does not list', async () => {
    await expect(verifyParRequest(metadata(['EdDSA']))).rejects.toThrow(
      "dpop jwt uses alg value 'ES256' but allowed dpop signging alg values are EdDSA"
    )
    await expect(verifyParRequest(metadata(['ES256']))).resolves.toBeDefined()
  })

  test('accepts any alg when the metadata does not list dpop signing algs', async () => {
    await expect(verifyTokenRequest(metadata())).resolves.toBeDefined()
    await expect(verifyParRequest(metadata())).resolves.toBeDefined()
  })

  test('uses allowedSigningAlgs over the metadata', async () => {
    await expect(verifyTokenRequest(metadata(['EdDSA']), ['ES256'])).resolves.toBeDefined()
  })

  test('escapes the alg in the error', async () => {
    const [header, ...rest] = dpopJwt.split('.')
    const decoded = JSON.parse(Buffer.from(header, 'base64url').toString())
    const tampered = [
      Buffer.from(JSON.stringify({ ...decoded, alg: 'ES256\nfake' })).toString('base64url'),
      ...rest,
    ].join('.')

    await expect(
      verifyDpopJwt({ dpopJwt: tampered, request, callbacks, allowedSigningAlgs: ['EdDSA'] })
    ).rejects.toThrow(
      expect.objectContaining({
        errorResponse: expect.objectContaining({
          error_description: expect.stringContaining("dpop jwt uses alg value 'ES256\\nfake' but"),
        }),
      })
    )
  })
})
