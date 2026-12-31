import { Headers } from '@openid4vc/utils'
import { CommonMediaTypes } from '@owf/identity-common'
import type { Jwk } from '@owf/jose'
import { decodeJwt, signJwt } from '@owf/jose'
import * as jose from 'jose'
import { beforeAll, describe, expect, test } from 'vitest'
import { verifyPreAuthorizedCodeAccessTokenRequest } from '../../access-token/verify-access-token-request'
import { createClientAttestationJwt } from '../../client-attestation/client-attestation'
import {
  oauthClientAttestationHeader,
  oauthClientAttestationPopHeader,
} from '../../client-attestation/z-client-attestation'
import { clientAuthenticationClientAttestationJwtDpop } from '../../client-authentication'
import { createDpopJwt } from '../../dpop/dpop'
import { zDpopJwtHeader, zDpopJwtPayload } from '../../dpop/z-dpop'
import type { AuthorizationServerMetadata } from '../../metadata/authorization-server/z-authorization-server-metadata'
import { preAuthorizedCodeGrantIdentifier } from '../../z-grant-type'
import { callbacks, getSignJwsCallback, testAttester } from '../util.mjs'

const request = {
  headers: new Headers(),
  method: 'POST',
  url: 'https://request.com/token',
} as const

const authorizationServerMetadata = {
  issuer: 'https://server.com',
  token_endpoint: 'https://server.com/token',
} satisfies AuthorizationServerMetadata

async function generateEs256Key() {
  const { publicKey, privateKey } = await jose.generateKeyPair('ES256', { extractable: true })
  return {
    privateJwk: (await jose.exportJWK(privateKey)) as Jwk,
    publicJwk: (await jose.exportJWK(publicKey)) as Jwk,
  }
}

function decodeDpop(compact: string) {
  return decodeJwt({ jwt: compact, headerSchema: zDpopJwtHeader, payloadSchema: zDpopJwtPayload })
}

describe('DPoP-bound client attestation (attest_jwt_client_auth_dpop)', () => {
  // Attester signs the client attestation; the instance key is both the confirmation key and the DPoP key.
  let instance: Awaited<ReturnType<typeof generateEs256Key>>
  let other: Awaited<ReturnType<typeof generateEs256Key>>
  let signJws: ReturnType<typeof getSignJwsCallback>
  let clientAttestationJwt: string

  beforeAll(async () => {
    instance = await generateEs256Key()
    other = await generateEs256Key()
    signJws = getSignJwsCallback([instance.privateJwk, other.privateJwk])

    clientAttestationJwt = await createClientAttestationJwt({
      callbacks: { signJws },
      clientId: 'wallet',
      confirmation: { jwk: instance.publicJwk },
      expiresAt: new Date(Date.now() + 3600 * 1000),
      signer: testAttester.signer,
    })
  })

  describe('clientAuthenticationClientAttestationJwtDpop', () => {
    test('emits the attestation + a single DPoP proof (no separate PoP header)', async () => {
      const headers = new Headers()
      await clientAuthenticationClientAttestationJwtDpop({
        clientAttestationJwt,
        callbacks: { signJws, generateRandom: callbacks.generateRandom, hash: callbacks.hash },
        challenge: 'challenge-123',
      })({
        authorizationServerMetadata,
        url: authorizationServerMetadata.token_endpoint,
        method: 'POST',
        headers,
        contentType: CommonMediaTypes.XWwwFormUrlencoded,
        body: {},
      })

      expect(headers.get(oauthClientAttestationHeader)).toBe(clientAttestationJwt)
      expect(headers.get(oauthClientAttestationPopHeader)).toBeNull()

      const dpop = headers.get('DPoP')
      expect(dpop).not.toBeNull()
      const { header, payload } = decodeDpop(dpop as string)
      expect(header.typ).toBe('dpop+jwt')
      expect(header.jwk).toEqual(instance.publicJwk)
      expect(payload.htu).toBe(authorizationServerMetadata.token_endpoint)
      expect(payload.htm).toBe('POST')
      expect(payload.nonce).toBe('challenge-123')
    })

    test('prefers a server-provided attestationChallenge over the static challenge', async () => {
      const headers = new Headers()
      await clientAuthenticationClientAttestationJwtDpop({
        clientAttestationJwt,
        callbacks: { signJws, generateRandom: callbacks.generateRandom, hash: callbacks.hash },
        challenge: 'static-challenge',
      })({
        authorizationServerMetadata,
        url: authorizationServerMetadata.token_endpoint,
        method: 'POST',
        headers,
        contentType: CommonMediaTypes.XWwwFormUrlencoded,
        body: {},
        attestationChallenge: 'server-challenge',
      })

      const { payload } = decodeDpop(headers.get('DPoP') as string)
      expect(payload.nonce).toBe('server-challenge')
    })
  })

  describe('authorization server verification', () => {
    async function createCombinedDpopProof(signerJwk: { privateJwk: Jwk; publicJwk: Jwk }, nonce?: string) {
      return createDpopJwt({
        callbacks: { ...callbacks, signJws },
        request,
        signer: { method: 'jwk', alg: 'ES256', publicJwk: signerJwk.publicJwk },
        nonce,
      })
    }

    function verify(
      dpopJwt: string,
      extra?: {
        expectedNonce?: string
        authorizationServerMetadata?: AuthorizationServerMetadata
        clientAttestationJwt?: string
      }
    ) {
      return verifyPreAuthorizedCodeAccessTokenRequest({
        authorizationServerMetadata: extra?.authorizationServerMetadata ?? authorizationServerMetadata,
        accessTokenRequest: {
          grant_type: preAuthorizedCodeGrantIdentifier,
          'pre-authorized_code': 'code-123',
        },
        grant: { grantType: preAuthorizedCodeGrantIdentifier, preAuthorizedCode: 'code-123' },
        callbacks,
        expectedPreAuthorizedCode: 'code-123',
        request,
        dpop: { required: true, jwt: dpopJwt, allowedSigningAlgs: ['ES256'], expectedNonce: extra?.expectedNonce },
        clientAttestation: {
          required: true,
          clientAttestationJwt: extra?.clientAttestationJwt ?? clientAttestationJwt,
        },
      })
    }

    test('verifies a combined-mode request and returns no separate PoP', async () => {
      const dpopJwt = await createCombinedDpopProof(instance)

      const result = await verify(dpopJwt)

      expect(result.clientAttestation?.clientAttestation.payload.sub).toBe('wallet')
      expect(result.clientAttestation?.clientAttestationPop).toBeUndefined()
      expect(result.dpop?.jwkThumbprint).toEqual(expect.any(String))
    })

    test('rejects when the DPoP key does not match the attestation cnf jwk', async () => {
      const dpopJwt = await createCombinedDpopProof(other)

      await expect(verify(dpopJwt)).rejects.toThrow('match the JWK thumbprint of the client attestation')
    })

    test('reports a client attestation that fails schema validation as invalid_client', async () => {
      const now = Math.floor(Date.now() / 1000)
      const { jwt: clientAttestationWithoutSub } = await signJwt({
        signer: testAttester.signer,
        signJwsCallback: signJws,
        header: { typ: 'oauth-client-attestation+jwt', alg: 'ES256' },
        payload: { iat: now, exp: now + 300, cnf: { jwk: instance.publicJwk } },
      })
      const dpopJwt = await createCombinedDpopProof(instance)

      await expect(verify(dpopJwt, { clientAttestationJwt: clientAttestationWithoutSub })).rejects.toMatchObject({
        status: 401,
        errorResponse: { error: 'invalid_client' },
      })
    })

    test('rejects a combined-mode attestation without a DPoP proof', async () => {
      await expect(
        verifyPreAuthorizedCodeAccessTokenRequest({
          authorizationServerMetadata,
          accessTokenRequest: {
            grant_type: preAuthorizedCodeGrantIdentifier,
            'pre-authorized_code': 'code-123',
          },
          grant: { grantType: preAuthorizedCodeGrantIdentifier, preAuthorizedCode: 'code-123' },
          callbacks,
          expectedPreAuthorizedCode: 'code-123',
          request,
          clientAttestation: { required: true, clientAttestationJwt },
        })
      ).rejects.toThrow('requires a DPoP proof')
    })

    test('rejects when the expected challenge does not match the DPoP nonce', async () => {
      const dpopJwt = await createCombinedDpopProof(instance, 'the-challenge')

      // draft 12 §7.4: the combined mode uses the DPoP error instead of `use_attestation_challenge`
      await expect(verify(dpopJwt, { expectedNonce: 'a-different-challenge' })).rejects.toMatchObject({
        errorResponse: { error: 'use_dpop_nonce' },
        headers: { 'DPoP-Nonce': 'a-different-challenge' },
      })
    })

    test('rejects when the AS advertises client auth methods but not attest_jwt_client_auth_dpop', async () => {
      const dpopJwt = await createCombinedDpopProof(instance)

      await expect(
        verify(dpopJwt, {
          authorizationServerMetadata: {
            ...authorizationServerMetadata,
            token_endpoint_auth_methods_supported: ['attest_jwt_client_auth'],
          },
        })
      ).rejects.toThrow("does not support the 'attest_jwt_client_auth_dpop'")
    })

    test('accepts when the AS advertises attest_jwt_client_auth_dpop', async () => {
      const dpopJwt = await createCombinedDpopProof(instance)

      const result = await verify(dpopJwt, {
        authorizationServerMetadata: {
          ...authorizationServerMetadata,
          token_endpoint_auth_methods_supported: ['attest_jwt_client_auth_dpop'],
        },
      })

      expect(result.clientAttestation?.clientAttestation.payload.sub).toBe('wallet')
    })
  })
})
