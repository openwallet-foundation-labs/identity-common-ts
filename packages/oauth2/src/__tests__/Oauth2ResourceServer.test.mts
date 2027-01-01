import { CommonMediaTypes } from '@owf/identity-common'
import { JoseError, type Jwk, type JwkSet, jwsHeaderFromSigner, signJwt } from '@owf/jose'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { createAccessTokenJwt } from '../access-token/create-access-token'
import { verifyJwtProfileAccessToken } from '../access-token/verify-access-token'
import { createDpopJwt } from '../dpop/dpop'
import { Oauth2ResourceUnauthorizedError } from '../error/Oauth2ResourceUnauthorizedError'
import type { AuthorizationServerMetadata } from '../metadata/authorization-server/z-authorization-server-metadata'
import { Oauth2ResourceServer } from '../Oauth2ResourceServer'
import { callbacks, getSignJwsCallback } from './util.mjs'

const server = setupServer()

const dpopSignerJwk = {
  kty: 'EC',
  d: '6xn3gj1pQisseLDhd1qtGbBr9oWBwxxvAMBSDerbSzk',
  crv: 'P-256',
  x: 'CQHN_Jmxy4yDZzDmudBArRip9DtU8bpNDdtya7yj6f4',
  y: 'sDsPt93iLO7eZdt0-qVwD3bRAaG1V_3wmYdw3dr_lfs',
} satisfies Jwk
const { d: _, ...dpopSignerJwkPublic } = dpopSignerJwk

const accessTokenSignerJwk = {
  kid: 'access-token-key',
  kty: 'EC',
  d: 'V_ksBfnmJBl9vU-GLs3LiNxgA3PV8he5u7NOYqcDWfo',
  crv: 'P-256',
  x: 'rQbiDHRutR4YcJaWRV54Dx-sx81VlK7xuohm4-RXRT0',
  y: 'YM4MRy90G9PW59wKcawyrHDCPp7QsE6l5QT-H2Koz_M',
} satisfies Jwk

const { d: __, ...accessTokenSignerJwkPublic } = accessTokenSignerJwk

const authorizationServerMetadata = {
  issuer: 'https://authorization-server.com',
  token_endpoint: 'https://authorization-server.com/token',
  jwks_uri: 'https://authorization-server.com/jwks.json',
} satisfies AuthorizationServerMetadata

describe('Oauth2ResourceServer', () => {
  beforeAll(() => {
    server.listen()
  })

  afterEach(() => {
    server.resetHandlers()
  })

  afterAll(() => {
    server.close()
  })

  test('verifies resource request', async () => {
    server.resetHandlers(
      http.get(authorizationServerMetadata.jwks_uri, () =>
        HttpResponse.json({ keys: [accessTokenSignerJwkPublic] } satisfies JwkSet, {
          headers: { 'Content-Type': CommonMediaTypes.JwkSet },
        })
      )
    )

    const resourceServer = new Oauth2ResourceServer({
      callbacks: {
        ...callbacks,
        fetch,
      },
    })

    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([dpopSignerJwk, accessTokenSignerJwk]),
      },
      expiresInSeconds: 300,
      signer: {
        method: 'custom',
        alg: 'ES256',
        kid: accessTokenSignerJwkPublic.kid,
      },
      subject: 'pre-auth-code',
      dpop: {
        jwk: dpopSignerJwkPublic,
      },
      now: new Date('2024-10-01'),
      scope: 'PidSdJwt PidMdoc',
    })

    const dpopJwt = await createDpopJwt({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([dpopSignerJwk, accessTokenSignerJwk]),
      },
      request: {
        method: 'POST',
        url: 'https://resource-server.com/endpoint',
      },
      signer: {
        method: 'jwk',
        alg: 'ES256',
        publicJwk: dpopSignerJwkPublic,
      },
      accessToken: jwt,
      // The request is verified at this same moment, and a dpop proof issued in the future is not
      // valid — `iat` is compared against `now` like `exp` and `nbf` are.
      issuedAt: new Date('2024-10-01'),
    })

    const { dpop, tokenPayload } = await resourceServer.verifyResourceRequest({
      authorizationServers: [authorizationServerMetadata],
      request: {
        method: 'POST',
        url: 'https://resource-server.com/endpoint',
        headers: new Headers({
          Authorization: `DPoP ${jwt}`,
          DPoP: dpopJwt,
        }),
      },
      now: new Date('2024-10-01'),
      resourceServer: 'https://resource-server.com',
    })

    expect(dpop?.jwk).toEqual(dpopSignerJwkPublic)
    expect(tokenPayload).toEqual({
      aud: 'https://resource-server.com',
      cnf: {
        jkt: '-ROyTPYQqpxRbFqDVzNZrt_U0-zeAz0Wxmpv4TxlgLM',
      },
      exp: 1727741100,
      iat: 1727740800,
      iss: 'https://authorization-server.com',
      jti: expect.any(String),
      scope: 'PidSdJwt PidMdoc',
      sub: 'pre-auth-code',
    })
  })

  // RFC 9449 Section 9
  test.each(['DPoP', 'Bearer'])('requests a DPoP nonce for an access token sent as %s', async (scheme) => {
    server.resetHandlers(
      http.get(authorizationServerMetadata.jwks_uri, () =>
        HttpResponse.json({ keys: [accessTokenSignerJwkPublic] } satisfies JwkSet, {
          headers: { 'Content-Type': CommonMediaTypes.JwkSet },
        })
      )
    )

    const signCallbacks = { ...callbacks, signJws: getSignJwsCallback([dpopSignerJwk, accessTokenSignerJwk]) }
    const request = { method: 'POST' as const, url: 'https://resource-server.com/endpoint' }
    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: signCallbacks,
      expiresInSeconds: 300,
      signer: { method: 'custom', alg: 'ES256', kid: accessTokenSignerJwkPublic.kid },
      subject: 'subject',
      dpop: { jwk: dpopSignerJwkPublic },
    })

    const verify = async (nonce?: string) =>
      new Oauth2ResourceServer({ callbacks: { ...callbacks, fetch } }).verifyResourceRequest({
        authorizationServers: [authorizationServerMetadata],
        request: {
          ...request,
          headers: new Headers({
            Authorization: `${scheme} ${jwt}`,
            DPoP: await createDpopJwt({
              callbacks: signCallbacks,
              request,
              signer: { method: 'jwk', alg: 'ES256', publicJwk: dpopSignerJwkPublic },
              accessToken: jwt,
              nonce,
            }),
          }),
        },
        resourceServer: 'https://resource-server.com',
        dpop: { expectedNonce: 'server-nonce' },
      })

    const error = await verify().catch((error) => error)
    expect(error).toBeInstanceOf(Oauth2ResourceUnauthorizedError)
    expect(error.headers).toEqual({ 'DPoP-Nonce': 'server-nonce' })
    expect(error.toHeaderValue()).toBe(
      'DPoP error="use_dpop_nonce", error_description="The DPoP proof does not contain the nonce provided by the server"'
    )
    await expect(verify('server-nonce')).resolves.toBeDefined()
  })

  test('matches the authentication scheme case-insensitively', async () => {
    server.resetHandlers(
      http.get(authorizationServerMetadata.jwks_uri, () =>
        HttpResponse.json({ keys: [accessTokenSignerJwkPublic] } satisfies JwkSet, {
          headers: { 'Content-Type': CommonMediaTypes.JwkSet },
        })
      )
    )

    const resourceServer = new Oauth2ResourceServer({
      callbacks: {
        ...callbacks,
        fetch,
      },
    })

    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([dpopSignerJwk, accessTokenSignerJwk]),
      },
      expiresInSeconds: 300,
      signer: {
        method: 'custom',
        alg: 'ES256',
        kid: accessTokenSignerJwkPublic.kid,
      },
      subject: 'pre-auth-code',
      dpop: {
        jwk: dpopSignerJwkPublic,
      },
      now: new Date('2024-10-01'),
    })

    const dpopJwt = await createDpopJwt({
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([dpopSignerJwk, accessTokenSignerJwk]),
      },
      request: {
        method: 'POST',
        url: 'https://resource-server.com/endpoint',
      },
      signer: {
        method: 'jwk',
        alg: 'ES256',
        publicJwk: dpopSignerJwkPublic,
      },
      accessToken: jwt,
      // The request is verified at this same moment, and a dpop proof issued in the future is not valid
      issuedAt: new Date('2024-10-01'),
    })

    const { scheme, dpop } = await resourceServer.verifyResourceRequest({
      authorizationServers: [authorizationServerMetadata],
      request: {
        method: 'POST',
        url: 'https://resource-server.com/endpoint',
        headers: new Headers({
          Authorization: `dpOp ${jwt}`,
          DPoP: dpopJwt,
        }),
      },
      now: new Date('2024-10-01'),
      resourceServer: 'https://resource-server.com',
    })

    expect(scheme).toEqual('DPoP')
    expect(dpop?.jwk).toEqual(dpopSignerJwkPublic)

    await expect(
      resourceServer.verifyResourceRequest({
        authorizationServers: [authorizationServerMetadata],
        request: {
          method: 'POST',
          url: 'https://resource-server.com/endpoint',
          headers: new Headers({ Authorization: `Basic ${jwt}` }),
        },
        now: new Date('2024-10-01'),
        resourceServer: 'https://resource-server.com',
      })
    ).rejects.toThrow(`Provided authentication scheme 'Basic' is not allowed.`)
  })

  test('verifies resource request using the getJwks callback, without fetching the jwks_uri', async () => {
    let jwksRequestCount = 0
    server.resetHandlers(
      http.get(authorizationServerMetadata.jwks_uri, () => {
        jwksRequestCount++
        return HttpResponse.json({ keys: [accessTokenSignerJwkPublic] } satisfies JwkSet, {
          headers: { 'Content-Type': CommonMediaTypes.JwkSet },
        })
      })
    )

    const getJwksCalls: unknown[] = []
    const resourceServer = new Oauth2ResourceServer({
      callbacks: {
        ...callbacks,
        fetch,
        getJwks: (jwksUri, options) => {
          getJwksCalls.push([jwksUri, options])
          return { keys: [accessTokenSignerJwkPublic] }
        },
      },
    })

    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([accessTokenSignerJwk]),
      },
      expiresInSeconds: 300,
      signer: {
        method: 'custom',
        alg: 'ES256',
        kid: accessTokenSignerJwkPublic.kid,
      },
      subject: 'pre-auth-code',
      now: new Date('2024-10-01'),
    })

    const { tokenPayload } = await resourceServer.verifyResourceRequest({
      authorizationServers: [authorizationServerMetadata],
      request: {
        method: 'POST',
        url: 'https://resource-server.com/endpoint',
        headers: new Headers({ Authorization: `Bearer ${jwt}` }),
      },
      now: new Date('2024-10-01'),
      resourceServer: 'https://resource-server.com',
    })

    expect(tokenPayload.sub).toEqual('pre-auth-code')
    // The kid lets a caching callback fetch the JWK Set again when it lacks the key
    expect(getJwksCalls).toEqual([[authorizationServerMetadata.jwks_uri, { kid: accessTokenSignerJwk.kid }]])
    expect(jwksRequestCount).toEqual(0)
  })

  test('rejects a jwks from the getJwks callback that does not pass validation', async () => {
    let jwksRequestCount = 0
    server.resetHandlers(
      http.get(authorizationServerMetadata.jwks_uri, () => {
        jwksRequestCount++
        return HttpResponse.json({ keys: [accessTokenSignerJwkPublic] } satisfies JwkSet, {
          headers: { 'Content-Type': CommonMediaTypes.JwkSet },
        })
      })
    )

    const resourceServer = new Oauth2ResourceServer({
      callbacks: {
        ...callbacks,
        fetch,
        // Not a valid jwk set, `keys` must be an array of jwks
        getJwks: () => ({ keys: 'not-an-array' }) as unknown as JwkSet,
      },
    })

    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([accessTokenSignerJwk]),
      },
      expiresInSeconds: 300,
      signer: {
        method: 'custom',
        alg: 'ES256',
        kid: accessTokenSignerJwkPublic.kid,
      },
      subject: 'pre-auth-code',
      now: new Date('2024-10-01'),
    })

    await expect(
      resourceServer.verifyResourceRequest({
        authorizationServers: [authorizationServerMetadata],
        request: {
          method: 'POST',
          url: 'https://resource-server.com/endpoint',
          headers: new Headers({ Authorization: `Bearer ${jwt}` }),
        },
        now: new Date('2024-10-01'),
        resourceServer: 'https://resource-server.com',
      })
    ).rejects.toThrow()

    // The invalid jwks is rejected, it does not silently fall back to fetching
    expect(jwksRequestCount).toEqual(0)
  })

  // What the authorization server responded with, or how the request to it failed, stays with the resource server
  test.each([
    [
      'the jwks_uri cannot be fetched',
      http.get(authorizationServerMetadata.jwks_uri, () => HttpResponse.error()),
      authorizationServerMetadata,
      { issues: [{ code: 'fetch_failed', context: { failure: 'request' } }] },
    ],
    [
      'the jwks does not match its schema',
      http.get(authorizationServerMetadata.jwks_uri, () =>
        HttpResponse.json({ keys: 'not-an-array' }, { headers: { 'Content-Type': CommonMediaTypes.JwkSet } })
      ),
      authorizationServerMetadata,
      { message: expect.stringContaining('Validation of JWKs') },
    ],
    [
      'the metadata of the authorization server is for another issuer',
      http.get(`${authorizationServerMetadata.issuer}/.well-known/oauth-authorization-server`, () =>
        HttpResponse.json({ ...authorizationServerMetadata, issuer: 'https://other-authorization-server.com' })
      ),
      { issuer: authorizationServerMetadata.issuer, allowIntrospection: false },
      { message: expect.stringContaining('does not match the provided issuer') },
    ],
  ])('gives the client a generic description when %s', async (_description, handler, authorizationServer, cause) => {
    server.resetHandlers(handler)

    const resourceServer = new Oauth2ResourceServer({ callbacks: { ...callbacks, fetch } })

    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([accessTokenSignerJwk]),
      },
      expiresInSeconds: 300,
      signer: {
        method: 'custom',
        alg: 'ES256',
        kid: accessTokenSignerJwkPublic.kid,
      },
      subject: 'pre-auth-code',
      now: new Date('2024-10-01'),
    })

    await expect(
      resourceServer.verifyResourceRequest({
        authorizationServers: [authorizationServer],
        request: {
          method: 'POST',
          url: 'https://resource-server.com/endpoint',
          headers: new Headers({ Authorization: `Bearer ${jwt}` }),
        },
        now: new Date('2024-10-01'),
        resourceServer: 'https://resource-server.com',
      })
    ).rejects.toMatchObject({
      wwwAuthenticateHeaders: [{ error: 'invalid_token', error_description: 'Invalid access token' }],
      cause,
    })
  })

  test('falls back to fetching the jwks_uri if the getJwks callback returns undefined', async () => {
    let jwksRequestCount = 0
    server.resetHandlers(
      http.get(authorizationServerMetadata.jwks_uri, () => {
        jwksRequestCount++
        return HttpResponse.json({ keys: [accessTokenSignerJwkPublic] } satisfies JwkSet, {
          headers: { 'Content-Type': CommonMediaTypes.JwkSet },
        })
      })
    )

    const resourceServer = new Oauth2ResourceServer({
      callbacks: {
        ...callbacks,
        fetch,
        getJwks: () => undefined,
      },
    })

    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: {
        ...callbacks,
        signJws: getSignJwsCallback([accessTokenSignerJwk]),
      },
      expiresInSeconds: 300,
      signer: {
        method: 'custom',
        alg: 'ES256',
        kid: accessTokenSignerJwkPublic.kid,
      },
      subject: 'pre-auth-code',
      now: new Date('2024-10-01'),
    })

    const { tokenPayload } = await resourceServer.verifyResourceRequest({
      authorizationServers: [authorizationServerMetadata],
      request: {
        method: 'POST',
        url: 'https://resource-server.com/endpoint',
        headers: new Headers({ Authorization: `Bearer ${jwt}` }),
      },
      now: new Date('2024-10-01'),
      resourceServer: 'https://resource-server.com',
    })

    expect(tokenPayload.sub).toEqual('pre-auth-code')
    expect(jwksRequestCount).toEqual(1)
  })

  describe('authorization servers given by issuer', () => {
    const otherIssuer = 'https://other-authorization-server.com'
    const verify = async (authorizationServers: string[]) => {
      const { jwt } = await createAccessTokenJwt({
        audience: 'https://resource-server.com',
        authorizationServer: authorizationServerMetadata.issuer,
        callbacks: { ...callbacks, signJws: getSignJwsCallback([accessTokenSignerJwk]) },
        expiresInSeconds: 300,
        signer: { method: 'custom', alg: 'ES256', kid: accessTokenSignerJwkPublic.kid },
        subject: 'pre-auth-code',
        now: new Date('2024-10-01'),
      })

      const resolvedIssuers: string[] = []
      const result = new Oauth2ResourceServer({
        callbacks: {
          ...callbacks,
          getJwks: () => ({ keys: [accessTokenSignerJwkPublic] }),
          getAuthorizationServerMetadata: (issuer) => {
            resolvedIssuers.push(issuer)
            return issuer === authorizationServerMetadata.issuer ? authorizationServerMetadata : null
          },
        },
      }).verifyResourceRequest({
        authorizationServers: authorizationServers.map((issuer) => ({ issuer, allowIntrospection: false })),
        request: {
          method: 'POST',
          url: 'https://resource-server.com/endpoint',
          headers: new Headers({ Authorization: `Bearer ${jwt}` }),
        },
        now: new Date('2024-10-01'),
        resourceServer: 'https://resource-server.com',
      })

      return { result, resolvedIssuers }
    }

    test('resolves only the authorization server of the jwt access token', async () => {
      const { result, resolvedIssuers } = await verify([otherIssuer, authorizationServerMetadata.issuer])

      await expect(result).resolves.toMatchObject({ authorizationServer: authorizationServerMetadata.issuer })
      expect(resolvedIssuers).toEqual([authorizationServerMetadata.issuer])
    })

    test('does not resolve the issuer of a jwt access token that is not listed', async () => {
      const { result, resolvedIssuers } = await verify([otherIssuer])

      await expect(result).rejects.toThrow(`unrecognized authorization server 'iss' value`)
      expect(resolvedIssuers).toEqual([])
    })
  })

  test('applies its allowed skew to the access token, and a per-call one takes precedence', async () => {
    const { jwt } = await createAccessTokenJwt({
      audience: 'https://resource-server.com',
      authorizationServer: authorizationServerMetadata.issuer,
      callbacks: { ...callbacks, signJws: getSignJwsCallback([accessTokenSignerJwk]) },
      expiresInSeconds: 300,
      signer: { method: 'custom', alg: 'ES256', kid: accessTokenSignerJwkPublic.kid },
      subject: 'pre-auth-code',
      now: new Date('2024-10-01T00:00:00Z'),
    })
    const verify = (resourceServer: Oauth2ResourceServer, allowedSkewInSeconds?: number) =>
      resourceServer.verifyResourceRequest({
        authorizationServers: [authorizationServerMetadata],
        request: {
          method: 'POST',
          url: 'https://resource-server.com/endpoint',
          headers: new Headers({ Authorization: `Bearer ${jwt}` }),
        },
        // 10 seconds after the token expired
        now: new Date('2024-10-01T00:05:10Z'),
        resourceServer: 'https://resource-server.com',
        allowedSkewInSeconds,
      })
    const getJwks = () => ({ keys: [accessTokenSignerJwkPublic] })
    const withDefault = new Oauth2ResourceServer({ callbacks: { ...callbacks, getJwks } })
    const withoutSkew = new Oauth2ResourceServer({ callbacks: { ...callbacks, getJwks }, allowedSkewInSeconds: 0 })

    await expect(verify(withDefault)).resolves.toBeDefined()
    await expect(verify(withoutSkew)).rejects.toThrow('(expired)')
    await expect(verify(withoutSkew, 30)).resolves.toBeDefined()
  })

  describe('token introspection', () => {
    const firstAuthorizationServer = {
      issuer: 'https://first-authorization-server.com',
      token_endpoint: 'https://first-authorization-server.com/token',
      introspection_endpoint: 'https://first-authorization-server.com/introspect',
    } satisfies AuthorizationServerMetadata

    const secondAuthorizationServer = {
      issuer: 'https://second-authorization-server.com',
      token_endpoint: 'https://second-authorization-server.com/token',
      introspection_endpoint: 'https://second-authorization-server.com/introspect',
    } satisfies AuthorizationServerMetadata

    const verifyOpaqueToken = (authorizationServers: AuthorizationServerMetadata[]) =>
      new Oauth2ResourceServer({
        callbacks: {
          ...callbacks,
          fetch,
          clientAuthentication: () => {},
        },
      }).verifyResourceRequest({
        authorizationServers,
        request: {
          method: 'POST',
          url: 'https://resource-server.com/endpoint',
          headers: new Headers({ Authorization: 'Bearer opaque-token' }),
        },
        resourceServer: 'https://resource-server.com',
      })

    test('accepts a token that introspection reports as active', async () => {
      server.resetHandlers(
        http.post(firstAuthorizationServer.introspection_endpoint, () =>
          HttpResponse.json({ active: true, sub: 'pre-auth-code' })
        )
      )

      const { tokenPayload, authorizationServer } = await verifyOpaqueToken([firstAuthorizationServer])
      expect(tokenPayload.sub).toEqual('pre-auth-code')
      expect(authorizationServer).toEqual(firstAuthorizationServer.issuer)
    })

    test('rejects a token that introspection reports as inactive', async () => {
      server.resetHandlers(
        http.post(firstAuthorizationServer.introspection_endpoint, () =>
          HttpResponse.json({ active: false, sub: 'pre-auth-code' })
        )
      )

      await expect(verifyOpaqueToken([firstAuthorizationServer])).rejects.toThrow(
        'Could not verify token as jwt or using token introspection.'
      )
    })

    test('rejects an inactive token when introspection at another authorization server fails', async () => {
      server.resetHandlers(
        http.post(firstAuthorizationServer.introspection_endpoint, () => HttpResponse.json({ active: false })),
        http.post(secondAuthorizationServer.introspection_endpoint, () => new HttpResponse(null, { status: 500 }))
      )

      await expect(verifyOpaqueToken([firstAuthorizationServer, secondAuthorizationServer])).rejects.toThrow(
        'Could not verify token as jwt or using token introspection.'
      )
    })

    const verifyOpaqueTokenByIssuer = async (
      authorizationServers: Array<{ issuer: string; allowIntrospection: boolean }>
    ) => {
      const knownAuthorizationServers = [firstAuthorizationServer, secondAuthorizationServer]
      const resolvedIssuers: string[] = []
      const result = new Oauth2ResourceServer({
        callbacks: {
          ...callbacks,
          fetch,
          clientAuthentication: () => {},
          getAuthorizationServerMetadata: (issuer) => {
            resolvedIssuers.push(issuer)
            return (
              knownAuthorizationServers.find((authorizationServer) => authorizationServer.issuer === issuer) ?? null
            )
          },
        },
      }).verifyResourceRequest({
        authorizationServers,
        request: {
          method: 'POST',
          url: 'https://resource-server.com/endpoint',
          headers: new Headers({ Authorization: 'Bearer opaque-token' }),
        },
        resourceServer: 'https://resource-server.com',
      })

      return { result, resolvedIssuers }
    }

    test('resolves authorization servers given by issuer one at a time, until one reports the token as active', async () => {
      server.resetHandlers(
        http.post(firstAuthorizationServer.introspection_endpoint, () => HttpResponse.json({ active: false })),
        http.post(secondAuthorizationServer.introspection_endpoint, () =>
          HttpResponse.json({ active: true, sub: 'pre-auth-code' })
        )
      )

      const { result, resolvedIssuers } = await verifyOpaqueTokenByIssuer([
        { issuer: 'https://unknown-authorization-server.com', allowIntrospection: true },
        { issuer: firstAuthorizationServer.issuer, allowIntrospection: true },
        { issuer: secondAuthorizationServer.issuer, allowIntrospection: true },
        { issuer: 'https://third-authorization-server.com', allowIntrospection: true },
      ])

      await expect(result).resolves.toMatchObject({ authorizationServer: secondAuthorizationServer.issuer })
      // An authorization server without metadata is skipped, and the one after the active result is never resolved
      expect(resolvedIssuers).toEqual([
        'https://unknown-authorization-server.com',
        firstAuthorizationServer.issuer,
        secondAuthorizationServer.issuer,
      ])
    })

    test('does not resolve or introspect at an authorization server that does not allow introspection', async () => {
      let introspectionCount = 0
      server.resetHandlers(
        http.post(firstAuthorizationServer.introspection_endpoint, () => {
          introspectionCount++
          return HttpResponse.json({ active: true, sub: 'pre-auth-code' })
        })
      )

      const { result, resolvedIssuers } = await verifyOpaqueTokenByIssuer([
        { issuer: firstAuthorizationServer.issuer, allowIntrospection: false },
      ])

      await expect(result).rejects.toThrow('Could not verify token as jwt or using token introspection.')
      expect(resolvedIssuers).toEqual([])
      expect(introspectionCount).toBe(0)
    })

    test('uses the authorization server that reports the token as active', async () => {
      server.resetHandlers(
        http.post(firstAuthorizationServer.introspection_endpoint, () => HttpResponse.json({ active: false })),
        http.post(secondAuthorizationServer.introspection_endpoint, () =>
          HttpResponse.json({ active: true, sub: 'pre-auth-code' })
        )
      )

      const { tokenPayload, authorizationServer } = await verifyOpaqueToken([
        firstAuthorizationServer,
        secondAuthorizationServer,
      ])
      expect(tokenPayload.sub).toEqual('pre-auth-code')
      expect(authorizationServer).toEqual(secondAuthorizationServer.issuer)
    })

    test.each([
      ['for another resource server', 'https://other-resource-server.com', new Date('2024-10-01')],
      ['that is expired', 'https://resource-server.com', new Date('2024-10-02')],
    ])('rejects a jwt access token %s without introspecting it', async (_description, audience, now) => {
      let introspectionCount = 0
      server.resetHandlers(
        http.post(firstAuthorizationServer.introspection_endpoint, () => {
          introspectionCount++
          return HttpResponse.json({ active: true, sub: 'pre-auth-code' })
        })
      )

      const accessTokenSigner = { method: 'custom', alg: 'ES256', kid: accessTokenSignerJwkPublic.kid } as const
      const { jwt } = await createAccessTokenJwt({
        audience,
        authorizationServer: firstAuthorizationServer.issuer,
        callbacks: { ...callbacks, signJws: getSignJwsCallback([accessTokenSignerJwk]) },
        expiresInSeconds: 300,
        signer: accessTokenSigner,
        subject: 'pre-auth-code',
        now: new Date('2024-10-01'),
      })

      const resourceServer = new Oauth2ResourceServer({
        callbacks: {
          ...callbacks,
          fetch,
          clientAuthentication: () => {},
          getJwks: () => ({ keys: [accessTokenSignerJwkPublic] }),
        },
      })
      await expect(
        resourceServer.verifyResourceRequest({
          authorizationServers: [
            { ...firstAuthorizationServer, jwks_uri: 'https://first-authorization-server.com/jwks' },
          ],
          request: {
            method: 'POST',
            url: 'https://resource-server.com/endpoint',
            headers: new Headers({ Authorization: `Bearer ${jwt}` }),
          },
          now,
          resourceServer: 'https://resource-server.com',
        })
      ).rejects.toMatchObject({
        // An error about the token itself is described to the client
        wwwAuthenticateHeaders: [
          expect.objectContaining({
            error: 'invalid_token',
            error_description: expect.stringContaining('Error during verification of access token jwt.'),
          }),
        ],
      })
      expect(introspectionCount).toBe(0)
    })
  })

  describe('access token typ', () => {
    const accessTokenSigner = { method: 'custom', alg: 'ES256', kid: accessTokenSignerJwkPublic.kid } as const
    const getJwks = () => ({ keys: [accessTokenSignerJwkPublic] })

    // An access token as `createAccessTokenJwt` creates it, but with the given typ
    const createAccessTokenWithTyp = async (typ: string) => {
      const { jwt } = await signJwt({
        header: { ...jwsHeaderFromSigner(accessTokenSigner), typ },
        payload: {
          iss: authorizationServerMetadata.issuer,
          aud: 'https://resource-server.com',
          sub: 'pre-auth-code',
          iat: 1727740800,
          exp: 1727741100,
          jti: 'access-token-jti',
        },
        signer: accessTokenSigner,
        signJwsCallback: getSignJwsCallback([accessTokenSignerJwk]),
      })

      return jwt
    }

    test.each(['application/at+jwt', 'AT+JWT', 'Application/AT+JWT'])(
      'verifies a resource request with an access token whose typ is %s',
      async (typ) => {
        const resourceServer = new Oauth2ResourceServer({ callbacks: { ...callbacks, getJwks } })

        const { tokenPayload } = await resourceServer.verifyResourceRequest({
          authorizationServers: [authorizationServerMetadata],
          request: {
            method: 'POST',
            url: 'https://resource-server.com/endpoint',
            headers: new Headers({ Authorization: `Bearer ${await createAccessTokenWithTyp(typ)}` }),
          },
          now: new Date('2024-10-01'),
          resourceServer: 'https://resource-server.com',
        })

        expect(tokenPayload.sub).toEqual('pre-auth-code')
      }
    )

    test('rejects a jwt whose typ is not at+jwt with a JoseError for the typ', async () => {
      // A resource server takes a jwt that is not an access token for an opaque token, so the reason is
      // only visible when verifying it as an access token
      const error = await verifyJwtProfileAccessToken({
        accessToken: await createAccessTokenWithTyp('JWT'),
        callbacks: { ...callbacks, getJwks },
        authorizationServers: [authorizationServerMetadata],
        resourceServer: 'https://resource-server.com',
        now: new Date('2024-10-01'),
      }).catch((e) => e)

      expect(error).toBeInstanceOf(JoseError)
      expect(error.message).toContain(`typ: typ must be at+jwt (invalid_typ)`)
    })
  })

  // RFC 9068 Section 4: a resource server verifies with the keys of the authorization server, and selects one
  // by the `kid` of the header (RFC 7515 Section 4.1.4)
  describe('access token key selection', () => {
    const accessTokenSigner = { method: 'custom', alg: 'ES256', kid: accessTokenSignerJwkPublic.kid } as const
    const otherJwkPublic = { ...dpopSignerJwkPublic, kid: 'previous-access-token-key' }

    const verify = (accessToken: string, keys: Jwk[]) =>
      verifyJwtProfileAccessToken({
        accessToken,
        callbacks: { ...callbacks, getJwks: () => ({ keys }) },
        authorizationServers: [authorizationServerMetadata],
        resourceServer: 'https://resource-server.com',
        now: new Date('2024-10-01'),
      })

    const createAccessTokenWithoutKid = async () => {
      const { jwt } = await signJwt({
        header: { typ: 'at+jwt' },
        payload: {
          iss: authorizationServerMetadata.issuer,
          aud: 'https://resource-server.com',
          sub: 'pre-auth-code',
          iat: 1727740800,
          exp: 1727741100,
          jti: 'access-token-jti',
        },
        signer: accessTokenSigner,
        signJwsCallback: getSignJwsCallback([accessTokenSignerJwk]),
      })

      return jwt
    }

    test('creates an access token with the kid of the signer, and verifies it against a jwks with several keys', async () => {
      const { jwt } = await createAccessTokenJwt({
        audience: 'https://resource-server.com',
        authorizationServer: authorizationServerMetadata.issuer,
        callbacks: { ...callbacks, signJws: getSignJwsCallback([accessTokenSignerJwk]) },
        expiresInSeconds: 300,
        signer: accessTokenSigner,
        subject: 'pre-auth-code',
        now: new Date('2024-10-01'),
      })

      const { header } = await verify(jwt, [otherJwkPublic, accessTokenSignerJwkPublic])
      expect(header).toEqual({ typ: 'at+jwt', alg: 'ES256', kid: 'access-token-key' })
    })

    test('rejects an access token without kid against a jwks with several keys', async () => {
      await expect(
        verify(await createAccessTokenWithoutKid(), [otherJwkPublic, accessTokenSignerJwkPublic])
      ).rejects.toThrow('No kid provided and the jwks contains 2 keys for this use.')
    })

    test('creates an access token without kid when the signer has none', async () => {
      const { kid: _, ...privateJwkWithoutKid } = accessTokenSignerJwk
      const { kid: __, ...publicJwkWithoutKid } = accessTokenSignerJwkPublic

      const { jwt } = await createAccessTokenJwt({
        audience: 'https://resource-server.com',
        authorizationServer: authorizationServerMetadata.issuer,
        callbacks: { ...callbacks, signJws: getSignJwsCallback([privateJwkWithoutKid]) },
        expiresInSeconds: 300,
        signer: { method: 'custom', alg: 'ES256' },
        subject: 'pre-auth-code',
        now: new Date('2024-10-01'),
      })

      const { header } = await verify(jwt, [publicJwkWithoutKid])
      expect(header).toStrictEqual({ typ: 'at+jwt', alg: 'ES256' })
    })
  })
})
