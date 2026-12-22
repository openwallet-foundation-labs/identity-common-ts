import {
  Oauth2AuthorizationServer,
  PkceCodeChallengeMethod,
  SupportedClientAuthenticationMethod,
} from '@openid4vc/oauth2'
import { decodeJwt, signJwt } from '@owf/jose'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test, vi } from 'vitest'
import {
  didJwk,
  getSignJwsCallback,
  getVerifyJwsCallback,
  callbacks as partialCallbacks,
  signerWithOwnKey,
  verifyJwsTrustingDids,
} from '../../../oauth2/src/__tests__/util.mjs'
import { type CredentialConfigurationSupportedWithFormats, Openid4vciClient, Openid4vciIssuer } from '../index.js'
import { fetchCredentialIssuerMetadata } from '../metadata/credential-issuer/credential-issuer-metadata.js'

const credentialIssuerJwk = {
  kid: 'credential-issuer',
  kty: 'EC',
  d: 'IfSdct8njqWDcMaLIO3ZGG-8a61t9acXxxFWFVDFx6Y',
  crv: 'P-256',
  x: 'ghHo8AZRPhIdmR9zO_aab0R7CsDah-XI5zht8GXo71w',
  y: 'Xfx_VfGzNfRVT5cNbi8jKZ3KMgKzqPGHWCT1yklA0UE',
}
const { d: __, ...credentialIssuerJwkPublic } = credentialIssuerJwk
// The wallet trusts the key of the credential issuer out of band
const credentialIssuerSigner = { method: 'custom', alg: 'ES256', kid: credentialIssuerJwk.kid } as const

const server = setupServer()

const callbacks = {
  ...partialCallbacks,
  fetch,
  signJws: getSignJwsCallback([credentialIssuerJwk]),
  verifyJws: getVerifyJwsCallback({ publicJwks: [credentialIssuerJwkPublic] }),
}

const issuer = new Openid4vciIssuer({
  callbacks,
})
const client = new Openid4vciClient({
  callbacks,
})
const authorizationServer = new Oauth2AuthorizationServer({ callbacks })

const authorizationServerMetadata = authorizationServer.createAuthorizationServerMetadata({
  issuer: 'https://oauth2-auth-server.com',
  token_endpoint: 'https://oauth2-auth-server.com/token',
  authorization_endpoint: 'https://oauth2-auth-server.com/authorize',
  jwks_uri: 'https://oauth2-auth-server.com/jwks.json',
  dpop_signing_alg_values_supported: ['ES256'],
  // TODO: verify this on the server
  require_pushed_authorization_requests: true,
  pushed_authorization_request_endpoint: 'https://oauth2-auth-server.com/par',
  code_challenge_methods_supported: [PkceCodeChallengeMethod.S256],
  token_endpoint_auth_methods_supported: [SupportedClientAuthenticationMethod.ClientAttestationJwt],
})

const credentialConfigurationsSupported = {
  pidSdJwt: {
    format: 'vc+sd-jwt',
    vct: 'https://sd-jwt.com',
    credential_signing_alg_values_supported: ['ES256'],
    cryptographic_binding_methods_supported: ['jwk'],
    proof_types_supported: {
      jwt: {
        proof_signing_alg_values_supported: ['ES256'],
      },
    },
    scope: 'PidSdJwt',
  },
} satisfies Record<string, CredentialConfigurationSupportedWithFormats>

const credentialIssuerMetadata = issuer.createCredentialIssuerMetadata({
  credential_issuer: 'https://oid4vc-ts-issuer.com',
  credential_endpoint: 'https://oid4vc-ts-issuer.com/credential',
  credential_configurations_supported: credentialConfigurationsSupported,
  authorization_servers: [authorizationServerMetadata.issuer],
  credential_request_encryption: {
    jwks: {
      keys: [{ ...credentialIssuerJwkPublic, kid: 'credential-request-key', alg: 'ECDH-ES' }],
    },
    enc_values_supported: ['A128GCM'],
    encryption_required: true,
  },
})

describe('Signed Credential Issuer Metadata', () => {
  beforeAll(() => {
    server.listen()
  })

  afterEach(() => {
    server.resetHandlers()
  })

  afterAll(() => {
    server.close()
  })

  test('does not sign images without the required uri (OpenID4VCI 1.0 Section 12.2.4)', async () => {
    const credentialIssuerMetadataJwt = await issuer.createSignedCredentialIssuerMetadataJwt({
      credentialIssuerMetadata: {
        ...credentialIssuerMetadata,
        // @ts-expect-error uri is required
        display: [{ name: 'Issuer', logo: { alt_text: 'Logo' } }],
      },
      signer: credentialIssuerSigner,
    })

    expect(decodeJwt({ jwt: credentialIssuerMetadataJwt }).payload.display).toStrictEqual([{ name: 'Issuer' }])
  })

  test('Create, resolve and verify signed credential issuer metadata', async () => {
    const credentialIssuerMetadataJwt = await issuer.createSignedCredentialIssuerMetadataJwt({
      credentialIssuerMetadata,
      signer: credentialIssuerSigner,
    })

    expect(decodeJwt({ jwt: credentialIssuerMetadataJwt })).toMatchObject({
      compact: credentialIssuerMetadataJwt,
      signature: expect.any(String),
      header: {
        alg: 'ES256',
        kid: credentialIssuerJwk.kid,
        typ: 'openidvci-issuer-metadata+jwt',
      },
      payload: {
        ...credentialIssuerMetadata,
        iat: expect.any(Number),
        sub: credentialIssuerMetadata.credential_issuer,
      },
    })

    const acceptHeaders: Array<string | null> = []
    server.resetHandlers(
      // Like issuers that support both, only return the signed metadata if the client accepts a JWT
      http.get(`${credentialIssuerMetadata.credential_issuer}/.well-known/openid-credential-issuer`, ({ request }) => {
        acceptHeaders.push(request.headers.get('Accept'))
        return request.headers.get('Accept')?.includes('application/jwt')
          ? HttpResponse.text(credentialIssuerMetadataJwt, { headers: { 'Content-Type': 'application/jwt' } })
          : HttpResponse.json(credentialIssuerMetadata)
      }),
      http.get(`${authorizationServerMetadata.issuer}/.well-known/openid-configuration`, () =>
        HttpResponse.text(undefined, { status: 404 })
      ),
      http.get(`${authorizationServerMetadata.issuer}/.well-known/oauth-authorization-server`, () =>
        HttpResponse.json(authorizationServerMetadata)
      )
    )

    // Overwrite for the mock
    callbacks.fetch = fetch

    const resolvedIssuerMetadata = await client.resolveIssuerMetadata(credentialIssuerMetadata.credential_issuer)
    expect(acceptHeaders).toEqual(['application/jwt, application/json;q=0.9'])
    expect(resolvedIssuerMetadata.credentialIssuer.credential_issuer).toStrictEqual(
      credentialIssuerMetadata.credential_issuer
    )
    expect(resolvedIssuerMetadata.credentialIssuer.credential_request_encryption).toEqual(
      credentialIssuerMetadata.credential_request_encryption
    )

    expect(resolvedIssuerMetadata.signedCredentialIssuer).toMatchObject({
      jwt: {
        compact: credentialIssuerMetadataJwt,
        signature: expect.any(String),
        header: {
          alg: 'ES256',
          kid: credentialIssuerJwk.kid,
          typ: 'openidvci-issuer-metadata+jwt',
        },
        payload: {
          ...credentialIssuerMetadata,
          iat: expect.any(Number),
          sub: credentialIssuerMetadata.credential_issuer,
        },
      },
      signer: { ...credentialIssuerSigner, publicJwk: credentialIssuerJwkPublic },
    })
  })

  test('Request only unsigned credential issuer metadata by default without a verifyJws callback', async () => {
    const credentialIssuerMetadataJwt = await issuer.createSignedCredentialIssuerMetadataJwt({
      credentialIssuerMetadata,
      signer: credentialIssuerSigner,
    })

    const acceptHeaders: Array<string | null> = []
    server.resetHandlers(
      http.get(`${credentialIssuerMetadata.credential_issuer}/.well-known/openid-credential-issuer`, ({ request }) => {
        acceptHeaders.push(request.headers.get('Accept'))
        return request.headers.get('Accept')?.includes('application/jwt')
          ? HttpResponse.text(credentialIssuerMetadataJwt, { headers: { 'Content-Type': 'application/jwt' } })
          : HttpResponse.json(credentialIssuerMetadata)
      })
    )

    const result = await fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
      callbacks: { fetch },
    })

    expect(acceptHeaders).toEqual(['application/json'])
    expect(result?.credentialIssuerMetadata.credential_issuer).toStrictEqual(credentialIssuerMetadata.credential_issuer)
    expect(result?.signed).toBeUndefined()
  })

  test('Request only unsigned credential issuer metadata if signed metadata is disallowed', async () => {
    const credentialIssuerMetadataJwt = await issuer.createSignedCredentialIssuerMetadataJwt({
      credentialIssuerMetadata,
      signer: credentialIssuerSigner,
    })

    const acceptHeaders: Array<string | null> = []
    server.resetHandlers(
      http.get(`${credentialIssuerMetadata.credential_issuer}/.well-known/openid-credential-issuer`, ({ request }) => {
        acceptHeaders.push(request.headers.get('Accept'))
        return request.headers.get('Accept')?.includes('application/jwt')
          ? HttpResponse.text(credentialIssuerMetadataJwt, { headers: { 'Content-Type': 'application/jwt' } })
          : HttpResponse.json(credentialIssuerMetadata)
      })
    )

    const result = await fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
      callbacks: { fetch, verifyJws: callbacks.verifyJws },
      signedMetadata: 'disallowed',
    })

    expect(acceptHeaders).toEqual(['application/json'])
    expect(result?.credentialIssuerMetadata.credential_issuer).toStrictEqual(credentialIssuerMetadata.credential_issuer)
    expect(result?.signed).toBeUndefined()
  })

  test('Request only signed credential issuer metadata if signed metadata is required', async () => {
    const credentialIssuerMetadataJwt = await issuer.createSignedCredentialIssuerMetadataJwt({
      credentialIssuerMetadata,
      signer: credentialIssuerSigner,
    })

    const acceptHeaders: Array<string | null> = []
    server.resetHandlers(
      http.get(`${credentialIssuerMetadata.credential_issuer}/.well-known/openid-credential-issuer`, ({ request }) => {
        acceptHeaders.push(request.headers.get('Accept'))
        return HttpResponse.text(credentialIssuerMetadataJwt, { headers: { 'Content-Type': 'application/jwt' } })
      })
    )

    const result = await fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
      callbacks: { fetch, verifyJws: callbacks.verifyJws },
      signedMetadata: 'required',
    })

    expect(acceptHeaders).toEqual(['application/jwt'])
    expect(result?.credentialIssuerMetadata.credential_issuer).toStrictEqual(credentialIssuerMetadata.credential_issuer)
    expect(result?.signed?.jwt.compact).toStrictEqual(credentialIssuerMetadataJwt)
  })

  test('Throw an error for unsigned credential issuer metadata if signed metadata is required', async () => {
    server.resetHandlers(
      http.get(`${credentialIssuerMetadata.credential_issuer}/.well-known/openid-credential-issuer`, () =>
        HttpResponse.json(credentialIssuerMetadata)
      )
    )

    await expect(
      client.resolveIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
        signedMetadata: 'required',
      })
    ).rejects.toThrow("Expected response to match content type application/jwt, but received 'application/json'")
  })

  test('Throw an error if signed metadata is preferred without a verifyJws callback', async () => {
    await expect(
      fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
        callbacks: { fetch },
        signedMetadata: 'preferred',
      })
    ).rejects.toThrow("Signed credential issuer metadata is preferred, but no 'verifyJws' callback provided")
  })

  test.each(['signed', 'application/jwt', 'constructor'])(
    "Throw an error for an unsupported 'signedMetadata' value %j",
    async (signedMetadata) => {
      await expect(
        fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
          callbacks: { fetch, verifyJws: callbacks.verifyJws },
          signedMetadata: signedMetadata as 'required',
        })
      ).rejects.toThrow("The 'signedMetadata' option must be one of 'required', 'preferred' or 'disallowed'")
    }
  )

  // Signed metadata as `createSignedCredentialIssuerMetadataJwt` creates it, but with the given typ
  const signCredentialIssuerMetadataJwt = async (
    typ: string,
    sub = credentialIssuerMetadata.credential_issuer,
    iat = Math.floor(Date.now() / 1000)
  ) => {
    const { jwt } = await signJwt({
      header: { typ, alg: 'ES256', kid: credentialIssuerJwk.kid },
      payload: {
        ...credentialIssuerMetadata,
        sub,
        iat,
      },
      signer: credentialIssuerSigner,
      signJwsCallback: callbacks.signJws,
    })

    return jwt
  }

  const serveSignedCredentialIssuerMetadata = (credentialIssuerMetadataJwt: string) =>
    server.resetHandlers(
      http.get(`${credentialIssuerMetadata.credential_issuer}/.well-known/openid-credential-issuer`, () =>
        HttpResponse.text(credentialIssuerMetadataJwt, { headers: { 'Content-Type': 'application/jwt' } })
      ),
      http.get(`${authorizationServerMetadata.issuer}/.well-known/openid-configuration`, () =>
        HttpResponse.text(undefined, { status: 404 })
      ),
      http.get(`${authorizationServerMetadata.issuer}/.well-known/oauth-authorization-server`, () =>
        HttpResponse.json(authorizationServerMetadata)
      )
    )

  describe('typ', () => {
    test.each(['application/openidvci-issuer-metadata+jwt', 'OpenIDVCI-Issuer-Metadata+JWT'])(
      'resolves signed credential issuer metadata whose typ is %s',
      async (typ) => {
        serveSignedCredentialIssuerMetadata(await signCredentialIssuerMetadataJwt(typ))

        const resolvedIssuerMetadata = await client.resolveIssuerMetadata(credentialIssuerMetadata.credential_issuer)

        expect(resolvedIssuerMetadata.signedCredentialIssuer?.jwt.header.typ).toEqual(typ)
      }
    )

    test('rejects signed credential issuer metadata whose typ is not openidvci-issuer-metadata+jwt', async () => {
      serveSignedCredentialIssuerMetadata(await signCredentialIssuerMetadataJwt('JWT'))

      await expect(client.resolveIssuerMetadata(credentialIssuerMetadata.credential_issuer)).rejects.toThrow(
        `typ: typ must be openidvci-issuer-metadata+jwt (invalid_typ)`
      )
    })

    test('rejects signed credential issuer metadata whose sub is another credential issuer', async () => {
      serveSignedCredentialIssuerMetadata(
        await signCredentialIssuerMetadataJwt('openidvci-issuer-metadata+jwt', 'https://other-issuer.example')
      )

      await expect(client.resolveIssuerMetadata(credentialIssuerMetadata.credential_issuer)).rejects.toThrow(
        /sub: .* \(claim_value_mismatch\)/
      )
    })
  })

  // OpenID4VCI 1.0 Section 12.2.3: the wallet must trust the signer of the metadata, but `verifyJws` accepts a key
  // from a `jwk` header, with which anyone could sign metadata for any credential issuer
  test('rejects signed credential issuer metadata signed with a jwk signer', async () => {
    serveSignedCredentialIssuerMetadata(
      await issuer.createSignedCredentialIssuerMetadataJwt({
        credentialIssuerMetadata,
        signer: signerWithOwnKey('jwk', credentialIssuerJwkPublic),
      })
    )

    await expect(
      fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
        callbacks: { fetch, verifyJws: callbacks.verifyJws },
        signedMetadata: 'required',
      })
    ).rejects.toThrow('method jwk')
  })

  // A credential issuer may sign its metadata with a DID, such as its did:web. It is passed to `verifyJws`, which
  // decides whether the wallet trusts the DID (OpenID4VCI 1.0 Section 12.2.3)
  test('verifies signed credential issuer metadata signed with a did signer only if verifyJws trusts the did', async () => {
    const didUrl = `${didJwk(credentialIssuerJwkPublic)}#0`
    serveSignedCredentialIssuerMetadata(
      await issuer.createSignedCredentialIssuerMetadataJwt({
        credentialIssuerMetadata,
        signer: signerWithOwnKey('did', credentialIssuerJwkPublic),
      })
    )
    const verifyJws = vi.fn(verifyJwsTrustingDids([didJwk(credentialIssuerJwkPublic)]))

    const result = await fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
      callbacks: { fetch, verifyJws },
      signedMetadata: 'required',
    })

    expect(verifyJws).toHaveBeenCalledWith(expect.objectContaining({ method: 'did', didUrl }), expect.anything())
    expect(result?.signed?.signer).toMatchObject({ method: 'did', didUrl })

    await expect(
      fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
        callbacks: { fetch, verifyJws: verifyJwsTrustingDids([]) },
        signedMetadata: 'required',
      })
    ).rejects.toThrow('Verification of the signed credential issuer metadata')
  })

  describe('allowedSkewInSeconds', () => {
    const now = new Date('2026-01-01T00:00:00Z')

    // Only Date is faked, so msw keeps working. The client has no `now` option.
    beforeAll(() => vi.useFakeTimers({ toFake: ['Date'], now }))
    afterAll(() => vi.useRealTimers())

    const serveMetadataIssuedIn10Seconds = async () =>
      serveSignedCredentialIssuerMetadata(
        await signCredentialIssuerMetadataJwt(
          'openidvci-issuer-metadata+jwt',
          credentialIssuerMetadata.credential_issuer,
          Math.floor(now.getTime() / 1000) + 10
        )
      )

    test('accepts signed metadata whose iat is 10 seconds in the future with the default skew', async () => {
      await serveMetadataIssuedIn10Seconds()

      const result = await fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
        callbacks: { fetch, verifyJws: callbacks.verifyJws },
        signedMetadata: 'required',
        now,
      })

      expect(result?.signed).toBeDefined()
    })

    test('rejects signed metadata whose iat is 10 seconds in the future with an allowed skew of 0', async () => {
      await serveMetadataIssuedIn10Seconds()

      await expect(
        fetchCredentialIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
          callbacks: { fetch, verifyJws: callbacks.verifyJws },
          signedMetadata: 'required',
          now,
          allowedSkewInSeconds: 0,
        })
      ).rejects.toThrow(/iat: .* \(not_yet_valid\)/)
    })

    test('uses the allowedSkewInSeconds of the client, unless resolveIssuerMetadata overrides it', async () => {
      await serveMetadataIssuedIn10Seconds()
      const clientWithoutSkew = new Openid4vciClient({ callbacks, allowedSkewInSeconds: 0 })

      await expect(clientWithoutSkew.resolveIssuerMetadata(credentialIssuerMetadata.credential_issuer)).rejects.toThrow(
        /iat: .* \(not_yet_valid\)/
      )
      await expect(
        clientWithoutSkew.resolveIssuerMetadata(credentialIssuerMetadata.credential_issuer, {
          allowedSkewInSeconds: 30,
        })
      ).resolves.toMatchObject({ signedCredentialIssuer: expect.any(Object) })
    })
  })

  test('names the legacy url in the error when the metadata was served there', async () => {
    const credentialIssuer = 'https://oid4vc-ts-issuer.com/tenant'
    server.use(
      http.get('https://oid4vc-ts-issuer.com/.well-known/openid-credential-issuer/tenant', () =>
        HttpResponse.json({}, { status: 404 })
      ),
      http.get('https://oid4vc-ts-issuer.com/tenant/.well-known/openid-credential-issuer', () =>
        HttpResponse.json(credentialIssuerMetadata)
      )
    )

    await expect(fetchCredentialIssuerMetadata(credentialIssuer, { callbacks: { fetch } })).rejects.toThrow(
      "in the well known credential issuer metadata at 'https://oid4vc-ts-issuer.com/tenant/.well-known/openid-credential-issuer' does not match"
    )
  })
})
