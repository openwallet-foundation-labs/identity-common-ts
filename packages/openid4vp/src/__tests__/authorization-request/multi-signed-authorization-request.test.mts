import type { SignJwsCallback, VerifyJwsCallback } from '@openid4vc/oauth2'
import { isJwtTyp } from '@owf/identity-common'
import { decodeBase64UrlJsonObject, encodeBase64UrlJson, type Jwk, type JwsSigner, signJwt } from '@owf/jose'
import * as jose from 'jose'
import { beforeAll, describe, expect, test, vi } from 'vitest'
import { callbacks, didJwk, getSignJwsCallback } from '../../../../oauth2/src/__tests__/util.mjs'
import {
  type CreateOpenid4vpMultiSignedAuthorizationRequestOptions,
  createOpenid4vpMultiSignedAuthorizationRequest,
  type Openid4vpMultiSignedAuthorizationRequest,
  type Openid4vpMultiSignedAuthorizationRequestPayload,
  type Openid4vpMultiSignedAuthorizationRequestSignature,
  parseOpenid4vpAuthorizationRequest,
  parseOpenid4vpAuthorizationResponse,
  type ResolveOpenid4vpAuthorizationRequestOptions,
  resolveOpenid4vpAuthorizationRequest,
} from '../../index.js'

const now = new Date('2026-01-01T00:00:00.000Z')
const seconds = Math.floor(now.getTime() / 1000)
const origin = 'https://origin1.example.com'

// The payload of the example in OpenID4VP 1.0 Appendix A.3.2.2
const payload: Openid4vpMultiSignedAuthorizationRequestPayload = {
  expected_origins: [origin, 'https://origin2.example.com'],
  response_type: 'vp_token',
  response_mode: 'dc_api',
  nonce: 'n-0S6_WzA2Mj',
  dcql_query: { credentials: [{ id: 'pid', format: 'dc+sd-jwt', meta: { vct_values: ['pid'] } }] },
  client_metadata: {
    vp_formats_supported: { 'dc+sd-jwt': { 'sd-jwt_alg_values': ['ES256'], 'kb-jwt_alg_values': ['ES256'] } },
  },
}

const createKey = async () => {
  const { privateKey, publicKey } = await jose.generateKeyPair('ES256', { extractable: true })
  return { privateJwk: (await jose.exportJWK(privateKey)) as Jwk, publicJwk: (await jose.exportJWK(publicKey)) as Jwk }
}

// Stands in for a certificate, as `x5c` is only checked to be base64 of one DER SEQUENCE
const certificate = 'MAA='

// OpenID4VP 1.0 Appendix A.3.2.2
describe('multi-signed authorization request', () => {
  let x509Key: Awaited<ReturnType<typeof createKey>>
  let didKey: Awaited<ReturnType<typeof createKey>>
  let x509: Openid4vpMultiSignedAuthorizationRequestSignature
  let did: Openid4vpMultiSignedAuthorizationRequestSignature
  let signJws: SignJwsCallback
  let verifyJws: VerifyJwsCallback

  beforeAll(async () => {
    ;[x509Key, didKey] = await Promise.all([createKey(), createKey()])

    x509 = {
      protectedHeader: {
        client_id: 'x509_san_dns:rp.example.com',
        verifier_info: [{ format: 'jwt', data: 'x509-attestation' }],
      },
      signer: { method: 'x5c', alg: 'ES256', x5c: [certificate] },
    }
    did = {
      protectedHeader: {
        client_id: `decentralized_identifier:${didJwk(didKey.publicJwk)}`,
        verifier_info: [{ format: 'jwt', data: 'did-attestation' }],
      },
      signer: { method: 'did', alg: 'ES256', didUrl: `${didJwk(didKey.publicJwk)}#0` },
    }

    const withCertificateKey = (signer: JwsSigner): JwsSigner =>
      signer.method === 'x5c' ? { method: 'jwk', alg: signer.alg, publicJwk: x509Key.publicJwk } : signer
    const sign = getSignJwsCallback([x509Key.privateJwk, didKey.privateJwk])
    signJws = (signer, context) => sign(withCertificateKey(signer), context)
    verifyJws = (signer, context) => callbacks.verifyJws(withCertificateKey(signer), context)
  })

  const create = async (
    signatures: CreateOpenid4vpMultiSignedAuthorizationRequestOptions['signatures'],
    { sign = signJws, ...parameters }: { sign?: SignJwsCallback; [parameter: string]: unknown } = {}
  ) =>
    (
      await createOpenid4vpMultiSignedAuthorizationRequest({
        authorizationRequestPayload: { ...payload, ...parameters },
        signatures,
        expiresInSeconds: 300,
        callbacks: { signJws: sign },
        now,
      })
    ).authorizationRequest

  const resolve = (
    authorizationRequestPayload: ResolveOpenid4vpAuthorizationRequestOptions['authorizationRequestPayload'],
    options: Partial<ResolveOpenid4vpAuthorizationRequestOptions> & { verifyJws?: VerifyJwsCallback } = {}
  ) =>
    resolveOpenid4vpAuthorizationRequest({
      authorizationRequestPayload,
      responseMode: { type: 'dc_api', expectedOrigin: origin },
      callbacks: {
        ...callbacks,
        verifyJws: options.verifyJws ?? verifyJws,
        getX509CertificateMetadata: () => ({ sanDnsNames: ['rp.example.com'], sanUriNames: [] }),
      },
      now,
      ...options,
    })

  /** Trusts one trust framework only */
  const only =
    (method: JwsSigner['method']): VerifyJwsCallback =>
    (signer, context) =>
      signer.method === method ? verifyJws(signer, context) : { verified: false }

  /** Changes the encoded protected header of a signature, without signing it again */
  const tamper = (
    request: Openid4vpMultiSignedAuthorizationRequest,
    index: number,
    change: Record<string, unknown>
  ): Openid4vpMultiSignedAuthorizationRequest => ({
    ...request,
    signatures: request.signatures.map((signature, i) =>
      i === index
        ? {
            ...signature,
            protected: encodeBase64UrlJson({
              ...decodeBase64UrlJsonObject(signature.protected as string, 'header'),
              ...change,
            }),
          }
        : signature
    ),
  })

  /** Signs a request the verifier of this library would not create */
  const signRaw = async (
    claims: Record<string, unknown>,
    headers: Record<string, unknown>[],
    unprotectedHeader?: jose.JWSHeaderParameters
  ) => {
    const jws = new jose.GeneralSign(new TextEncoder().encode(JSON.stringify(claims)))
    const key = await jose.importJWK(didKey.privateJwk as jose.JWK, 'ES256')
    for (const header of headers) {
      const signature = jws.addSignature(key).setProtectedHeader({ alg: 'ES256', kid: '#0', ...header })
      if (unprotectedHeader) signature.setUnprotectedHeader(unprotectedHeader)
    }
    return (await jws.sign()) as Openid4vpMultiSignedAuthorizationRequest
  }

  describe('create', () => {
    test('has the parameters of each client identifier in its protected header only', async () => {
      const request = await create([x509, did])

      expect(Object.keys(request).sort()).toEqual(['payload', 'signatures'])
      expect(decodeBase64UrlJsonObject(request.payload, 'payload')).toEqual({
        ...payload,
        aud: 'https://self-issued.me/v2',
        iat: seconds,
        exp: seconds + 300,
      })
      expect(request.signatures.map((s) => decodeBase64UrlJsonObject(s.protected as string, 'header'))).toEqual([
        { ...x509.protectedHeader, alg: 'ES256', typ: 'oauth-authz-req+jwt', x5c: [certificate] },
        { ...did.protectedHeader, alg: 'ES256', typ: 'oauth-authz-req+jwt', kid: `${didJwk(didKey.publicJwk)}#0` },
      ])
    })

    test.each([
      ['client_id', 'x509_san_dns:rp.example.com'],
      ['verifier_info', [{ format: 'jwt', data: 'attestation' }]],
      ['trust_chain', ['entity-statement']],
    ])('rejects %s in the payload', async (parameter, value) => {
      await expect(create([x509], { [parameter]: value })).rejects.toThrow(
        'MUST only be present in the protected header of each signature'
      )
    })

    test('rejects a payload without expected_origins', async () => {
      await expect(create([x509], { expected_origins: undefined })).rejects.toThrow(
        "The 'expected_origins' parameter MUST be present"
      )
    })

    test('rejects a response mode that is not for the DC API', async () => {
      await expect(create([x509], { response_mode: 'direct_post' })).rejects.toThrow('response_mode')
    })

    test('rejects a signature without client_id', async () => {
      await expect(create([{ ...x509, protectedHeader: {} as never }])).rejects.toThrow('client_id')
    })
  })

  describe('parse', () => {
    test('recognizes a multi-signed request', async () => {
      const request = await create([x509, did])

      expect(parseOpenid4vpAuthorizationRequest({ authorizationRequest: request })).toEqual({
        type: 'openid4vp_multi_signed',
        provided: 'params',
        params: request,
      })
    })

    test('ignores unrecognized payload and signatures parameters of an unsigned request', () => {
      expect(
        parseOpenid4vpAuthorizationRequest({
          authorizationRequest: { ...payload, payload: 'e30', signatures: [{ signature: 'c2ln' }] },
        }).type
      ).toBe('openid4vp_dc_api')
    })
  })

  describe('resolve', () => {
    test('uses the first signature that verifies, with its client and parameters only', async () => {
      const request = await create([x509, did])
      const resolved = await resolve(request)

      expect(resolved.client).toMatchObject({
        prefix: 'x509_san_dns',
        identifier: 'rp.example.com',
        effective: 'x509_san_dns:rp.example.com',
        clientMetadata: payload.client_metadata,
      })
      expect(resolved.authorizationRequestPayload).toMatchObject({ ...payload, ...x509.protectedHeader })
      expect(resolved.jar).toMatchObject({
        sendBy: 'value',
        signer: { method: 'x5c', publicJwk: x509Key.publicJwk },
        jwt: { compact: `${request.signatures[0].protected}.${request.payload}.${request.signatures[0].signature}` },
      })
    })

    test('skips a signature the wallet does not trust', async () => {
      const resolved = await resolve(await create([x509, did]), { verifyJws: only('did') })

      expect(resolved.client).toMatchObject({ prefix: 'decentralized_identifier' })
      expect(resolved.authorizationRequestPayload).toMatchObject({ ...payload, ...did.protectedHeader })
      expect(JSON.stringify(resolved)).not.toContain('x509')
    })

    test('does not verify a signature with a prefix that is not in client_id_prefixes_supported', async () => {
      const verify = vi.fn(verifyJws)
      const resolved = await resolve(await create([x509, did]), {
        verifyJws: verify,
        wallet: { metadata: { client_id_prefixes_supported: ['decentralized_identifier'] } },
      })

      expect(resolved.client.prefix).toBe('decentralized_identifier')
      expect(verify.mock.calls.map(([signer]) => signer.method)).toEqual(['did'])
    })

    test('does not take verifier_info from a signature that is not used', async () => {
      const withoutInfo = { ...did, protectedHeader: { client_id: did.protectedHeader.client_id } }
      const resolved = await resolve(await create([x509, withoutInfo]), { verifyJws: only('did') })

      expect(resolved.authorizationRequestPayload.verifier_info).toBeUndefined()
    })

    test.each([
      ['client_id', { client_id: 'x509_san_dns:attacker.example.com' }],
      ['verifier_info', { verifier_info: [{ format: 'jwt', data: 'forged' }] }],
      ['an unknown client identifier prefix', { client_id: 'unknown:rp.example.com' }],
      ['redirect_uri as prefix, which cannot be signed', { client_id: 'redirect_uri:https://rp.example.com' }],
      ['another typ', { typ: 'JWT' }],
      ['no typ', { typ: undefined }],
      ['an unknown critical parameter', { crit: ['unknown'], unknown: true }],
      ['no client_id', { client_id: undefined }],
      ['an empty verifier_info', { verifier_info: [] }],
    ])('skips a signature whose protected header was changed to have %s', async (_description, change) => {
      const request = tamper(await create([x509, did]), 0, change)

      const resolved = await resolve(request)
      expect(resolved.authorizationRequestPayload).toMatchObject(did.protectedHeader)

      const error = await resolve({ ...request, signatures: [request.signatures[0]] }).catch((error) => error)
      expect(error).toMatchObject({
        name: 'Openid4vpAuthorizationRequestError',
        isClientAuthenticated: false,
        client: undefined,
      })
      expect(error.authorizationRequestPayload).not.toHaveProperty('client_id')
      expect(error.authorizationRequestPayload).not.toHaveProperty('verifier_info')
    })

    test('rejects a request without a signature that can be used, with the payload but no client', async () => {
      const request = tamper(await create([x509, did]), 1, { typ: 'JWT' })
      const error = await resolve(request, { verifyJws: only('did') }).catch((error) => error)

      expect(error).toMatchObject({
        errorResponse: {
          error: 'invalid_request_object',
          error_description: 'None of the signatures of the multi-signed request can be used.',
        },
        isClientAuthenticated: false,
        client: undefined,
        jar: undefined,
      })
      expect(error.authorizationRequestPayload).toMatchObject(payload)
      expect(error.authorizationRequestPayload).not.toHaveProperty('client_id')
    })

    test('rejects a changed payload', async () => {
      const request = await create([x509, did])
      const changed = { ...decodeBase64UrlJsonObject(request.payload, 'payload'), nonce: 'other' }

      await expect(resolve({ ...request, payload: encodeBase64UrlJson(changed) })).rejects.toThrow(
        'The signature of the request object could not be verified.'
      )
    })

    test('rejects an expired request', async () => {
      await expect(
        resolve(await create([x509, did]), { now: new Date(now.getTime() + 3600_000) })
      ).rejects.toMatchObject({
        errorResponse: { error: 'invalid_request_object', error_description: expect.stringContaining('expired') },
      })
    })

    test('throws a mistake of the caller as is', async () => {
      await expect(resolve(await create([x509, did]), { allowedSkewInSeconds: Number.NaN })).rejects.toMatchObject({
        name: 'JoseError',
      })
    })

    test('rejects another origin than the expected_origins', async () => {
      await expect(
        resolve(await create([x509, did]), {
          responseMode: { type: 'dc_api', expectedOrigin: 'https://attacker.example.com' },
        })
      ).rejects.toMatchObject({
        errorResponse: {
          error: 'invalid_request',
          error_description: "The 'expected_origins' parameter MUST include the origin of the authorization request.",
        },
      })
    })

    test.each([
      ['without expected_origins', {}],
      // In the protected header the wallet must not use it (all other parameters MUST be in the payload)
      ['with expected_origins in the protected header', { expected_origins: [origin] }],
    ])('rejects a request %s', async (_description, header) => {
      const { expected_origins: _, ...claims } = payload
      const { client_id } = did.protectedHeader

      await expect(
        resolve(await signRaw(claims, [{ typ: 'oauth-authz-req+jwt', client_id, ...header }]))
      ).rejects.toThrow("The 'expected_origins' parameter MUST be present")
    })

    test.each(['client_id', 'verifier_info', 'trust_chain'])('rejects %s in the payload', async (parameter) => {
      const { client_id } = did.protectedHeader
      const value = parameter === 'client_id' ? client_id : parameter === 'verifier_info' ? [] : ['statement']

      await expect(
        resolve(await signRaw({ ...payload, [parameter]: value }, [{ typ: 'oauth-authz-req+jwt', client_id }]))
      ).rejects.toThrow('MUST only be present in the protected header of each signature')
    })

    test('does not use parameters of the unprotected header', async () => {
      const { client_id } = did.protectedHeader
      const typ = 'oauth-authz-req+jwt'

      await expect(resolve(await signRaw(payload, [{ typ }], { client_id }))).rejects.toThrow('client_id')
      await expect(resolve(await signRaw(payload, [{ client_id }], { typ }))).rejects.toThrow('typ')
      const resolved = await resolve(
        await signRaw(payload, [{ client_id, typ }], { verifier_info: [{ format: 'jwt', data: 'unsigned' }] })
      )
      expect(resolved.authorizationRequestPayload.verifier_info).toBeUndefined()
    })

    test('rejects a client_id that does not belong to the key of its signature', async () => {
      const client_id = `decentralized_identifier:${didJwk(x509Key.publicJwk)}`

      await expect(resolve(await create([{ ...did, protectedHeader: { client_id } }]))).rejects.toThrow(
        'must be signed by the same DID as the client identifier'
      )
    })

    test.each([{ type: 'direct_post' } as const, { type: 'iae', expectedUrl: 'https://issuer.example.com' } as const])(
      'rejects a multi-signed request outside of the DC API ($type)',
      async (responseMode) => {
        await expect(resolve(await create([x509]), { responseMode })).rejects.toThrow(
          'only allowed over the Digital Credentials API'
        )
      }
    )

    test('rejects a payload with a response mode that is not for the DC API', async () => {
      const claims = { ...payload, response_mode: 'direct_post', response_uri: 'https://rp.example.com' }
      const { client_id } = did.protectedHeader

      await expect(resolve(await signRaw(claims, [{ typ: 'oauth-authz-req+jwt', client_id }]))).rejects.toThrow(
        'response_mode'
      )
    })

    test('takes the trust_chain of openid_federation from the protected header', async () => {
      const trustChain: [string] = ['entity-statement']
      const request = await create(
        [
          {
            protectedHeader: { client_id: 'openid_federation:https://federation.example.com' },
            signer: { method: 'federation', alg: 'ES256', kid: 'key-1', trustChain },
          },
        ],
        { sign: getSignJwsCallback([{ ...didKey.privateJwk, kid: 'key-1' }]) }
      )
      const verify = vi.fn<VerifyJwsCallback>((signer, context) =>
        callbacks.verifyJws({ method: 'jwk', alg: signer.alg, publicJwk: didKey.publicJwk }, context)
      )
      const resolved = await resolve(request, { verifyJws: verify })

      expect(verify.mock.calls[0][0]).toMatchObject({ method: 'federation', kid: 'key-1', trustChain })
      expect(resolved.client).toMatchObject({ prefix: 'openid_federation', trustChain })
    })

    test('verifies the attestation of verifier_attestation in the protected header', async () => {
      const issuer = await createKey()
      const attestation = await signJwt({
        header: { typ: 'verifier-attestation+jwt', jwk: issuer.publicJwk },
        payload: {
          iss: 'https://trust.example',
          sub: 'verifier.example',
          exp: seconds + 3600,
          cnf: { jwk: didKey.publicJwk },
        },
        signer: { method: 'jwk', alg: 'ES256', publicJwk: issuer.publicJwk },
        signJwsCallback: getSignJwsCallback([issuer.privateJwk]),
      })
      const request = await create([
        x509,
        {
          protectedHeader: { client_id: 'verifier_attestation:verifier.example', jwt: attestation.jwt },
          signer: { method: 'jwk', alg: 'ES256', publicJwk: didKey.publicJwk },
        },
      ])
      const resolveWithTrust = (trusted: boolean) =>
        resolve(request, {
          verifyJws: (signer, context) =>
            isJwtTyp(context.protectedHeader.typ, 'verifier-attestation+jwt') && !trusted
              ? { verified: false }
              : only('jwk')(signer, context),
        })

      const resolved = await resolveWithTrust(true)
      expect(resolved.client).toMatchObject({ prefix: 'verifier_attestation', identifier: 'verifier.example' })
      expect(resolved.jar?.verifierAttestation?.payload.iss).toBe('https://trust.example')
      await expect(resolveWithTrust(false)).rejects.toThrow('None of the signatures')
    })
  })

  test('the verifier parses the response with the returned payload and the origin', async () => {
    const { authorizationRequestPayload } = await createOpenid4vpMultiSignedAuthorizationRequest({
      authorizationRequestPayload: payload,
      signatures: [x509, did],
      expiresInSeconds: 300,
      callbacks: { signJws },
    })

    await expect(
      parseOpenid4vpAuthorizationResponse({
        authorizationRequestPayload,
        authorizationResponse: { vp_token: { pid: ['presentation'] } },
        origin,
        callbacks,
      })
    ).resolves.toMatchObject({ type: 'dcql', expectedNonce: payload.nonce })
  })
})
