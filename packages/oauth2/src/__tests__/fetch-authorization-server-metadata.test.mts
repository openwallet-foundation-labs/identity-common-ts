import { ValidationError } from '@owf/identity-common'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { Oauth2Error } from '../error/Oauth2Error'
import { fetchAuthorizationServerMetadata } from '../metadata/authorization-server/authorization-server-metadata'
import type { AuthorizationServerMetadata } from '../metadata/authorization-server/z-authorization-server-metadata'

const server = setupServer()

const issuer = 'https://authorization-server.com'
const authorizationServerMetadata = {
  issuer,
  token_endpoint: 'https://authorization-server.com/token',
  jwks_uri: 'https://authorization-server.com/jwks.json',
} satisfies AuthorizationServerMetadata

describe('fetchAuthorizationServerMetadata', () => {
  beforeAll(() => server.listen())
  afterEach(() => server.resetHandlers())
  afterAll(() => server.close())

  test('fetches the metadata as authorizationServerMetadata, within its limit', async () => {
    server.resetHandlers(
      http.get('https://authorization-server.com/.well-known/oauth-authorization-server', () =>
        HttpResponse.json(authorizationServerMetadata)
      )
    )
    const types: string[] = []
    const callbacks = {
      fetch: (input: string, init: RequestInit, { type }: { type: string }) => {
        types.push(type)
        return fetch(input, init)
      },
    }

    await expect(fetchAuthorizationServerMetadata(issuer, callbacks)).resolves.toEqual(authorizationServerMetadata)
    expect(types).toEqual(['authorizationServerMetadata'])

    // The metadata is far larger than 10 bytes
    await expect(
      fetchAuthorizationServerMetadata(issuer, {
        ...callbacks,
        fetchLimits: { maxResponseBytesByType: { authorizationServerMetadata: 10 } },
      })
    ).rejects.toThrow('The response is larger than the maximum of 10 bytes')
  })

  test('uses metadata from the getAuthorizationServerMetadata callback without performing a request', async () => {
    let wellKnownRequestCount = 0
    server.resetHandlers(
      http.get('https://authorization-server.com/.well-known/*', () => {
        wellKnownRequestCount++
        return HttpResponse.json(authorizationServerMetadata)
      })
    )

    const requestedIssuers: string[] = []
    const metadata = await fetchAuthorizationServerMetadata(issuer, {
      fetch,
      getAuthorizationServerMetadata: (requestedIssuer) => {
        requestedIssuers.push(requestedIssuer)
        return authorizationServerMetadata
      },
    })

    expect(metadata).toEqual(authorizationServerMetadata)
    expect(requestedIssuers).toEqual([issuer])
    expect(wellKnownRequestCount).toEqual(0)
  })

  test('returns null without performing a request if the callback returns null', async () => {
    let wellKnownRequestCount = 0
    server.resetHandlers(
      http.get('https://authorization-server.com/.well-known/*', () => {
        wellKnownRequestCount++
        return HttpResponse.json(authorizationServerMetadata)
      })
    )

    const metadata = await fetchAuthorizationServerMetadata(issuer, {
      fetch,
      getAuthorizationServerMetadata: () => null,
    })

    expect(metadata).toBeNull()
    expect(wellKnownRequestCount).toEqual(0)
  })

  test('falls back to fetching if the callback returns undefined', async () => {
    let wellKnownRequestCount = 0
    server.resetHandlers(
      http.get('https://authorization-server.com/.well-known/oauth-authorization-server', () => {
        wellKnownRequestCount++
        return HttpResponse.json(authorizationServerMetadata)
      })
    )

    const metadata = await fetchAuthorizationServerMetadata(issuer, {
      fetch,
      getAuthorizationServerMetadata: () => undefined,
    })

    expect(metadata).toEqual(authorizationServerMetadata)
    expect(wellKnownRequestCount).toEqual(1)
  })

  test('sends an Accept header for JSON when fetching the metadata', async () => {
    const acceptHeaders: Array<string | null> = []
    server.resetHandlers(
      http.get('https://authorization-server.com/.well-known/oauth-authorization-server', ({ request }) => {
        acceptHeaders.push(request.headers.get('Accept'))
        return HttpResponse.json(authorizationServerMetadata)
      })
    )

    const metadata = await fetchAuthorizationServerMetadata(issuer, { fetch })

    expect(metadata).toEqual(authorizationServerMetadata)
    expect(acceptHeaders).toEqual(['application/json'])
  })

  test('throws if the callback returns metadata that does not pass validation', async () => {
    await expect(
      fetchAuthorizationServerMetadata(issuer, {
        fetch,
        // Missing the required `token_endpoint`
        getAuthorizationServerMetadata: () => ({ issuer }) as AuthorizationServerMetadata,
      })
    ).rejects.toThrow(ValidationError)
  })

  test('throws if the callback returns metadata for a different issuer', async () => {
    await expect(
      fetchAuthorizationServerMetadata(issuer, {
        fetch,
        getAuthorizationServerMetadata: () => ({
          ...authorizationServerMetadata,
          issuer: 'https://another-authorization-server.com',
        }),
      })
    ).rejects.toThrow(Oauth2Error)
  })

  test('tries the legacy well-known url when the request to the first one fails, e.g. as a CORS-policy blocks it', async () => {
    const issuerWithPath = 'https://authorization-server.com/tenant'
    const metadata = { ...authorizationServerMetadata, issuer: issuerWithPath }
    server.resetHandlers(
      http.get('https://authorization-server.com/.well-known/oauth-authorization-server/tenant', () =>
        HttpResponse.error()
      ),
      http.get('https://authorization-server.com/tenant/.well-known/oauth-authorization-server', () =>
        HttpResponse.json(metadata)
      )
    )

    await expect(fetchAuthorizationServerMetadata(issuerWithPath, { fetch })).resolves.toEqual(metadata)
  })

  test('tries the legacy well-known url when the request to the first one times out', async () => {
    const issuerWithPath = 'https://authorization-server.com/tenant'
    const metadata = { ...authorizationServerMetadata, issuer: issuerWithPath }
    server.resetHandlers(
      http.get('https://authorization-server.com/tenant/.well-known/oauth-authorization-server', () =>
        HttpResponse.json(metadata)
      )
    )
    const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError')

    await expect(
      fetchAuthorizationServerMetadata(issuerWithPath, {
        fetch: (input, init) =>
          input === 'https://authorization-server.com/.well-known/oauth-authorization-server/tenant'
            ? Promise.reject(timeout)
            : fetch(input, init),
      })
    ).resolves.toEqual(metadata)
  })
})
