import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { fetchCredentialIssuerMetadata } from '../../../metadata/credential-issuer/credential-issuer-metadata'

const server = setupServer()

const credentialIssuer = 'https://issuer.example/tenant'
const credentialIssuerMetadata = {
  credential_issuer: credentialIssuer,
  credential_endpoint: `${credentialIssuer}/credential`,
  credential_configurations_supported: {},
}

describe('fetchCredentialIssuerMetadata', () => {
  beforeAll(() => server.listen())
  afterEach(() => server.resetHandlers())
  afterAll(() => server.close())

  test('tries the legacy well-known url when the request to the first one fails, e.g. as a CORS-policy blocks it', async () => {
    server.resetHandlers(
      http.get('https://issuer.example/.well-known/openid-credential-issuer/tenant', () => HttpResponse.error()),
      http.get('https://issuer.example/tenant/.well-known/openid-credential-issuer', () =>
        HttpResponse.json(credentialIssuerMetadata)
      )
    )

    const result = await fetchCredentialIssuerMetadata(credentialIssuer, { callbacks: { fetch } })

    expect(result?.credentialIssuerMetadata.credential_issuer).toEqual(credentialIssuer)
  })

  describe('credential issuer with a trailing slash (OpenID4VCI 1.0 Section 12.2.2)', () => {
    const fetchFrom = async (credentialIssuer: string, servedUrl: string) => {
      const requestedUrls: string[] = []
      server.resetHandlers(
        http.get('https://issuer.example/*', ({ request }) => {
          requestedUrls.push(request.url)
          return request.url === servedUrl
            ? HttpResponse.json({ ...credentialIssuerMetadata, credential_issuer: credentialIssuer })
            : new HttpResponse(null, { status: 404 })
        })
      )

      const result = await fetchCredentialIssuerMetadata(credentialIssuer, { callbacks: { fetch } })
      expect(result?.credentialIssuerMetadata.credential_issuer).toEqual(credentialIssuer)

      return requestedUrls
    }

    test.each([
      ['https://issuer.example/tenant/', 'https://issuer.example/.well-known/openid-credential-issuer/tenant/'],
      ['https://issuer.example/', 'https://issuer.example/.well-known/openid-credential-issuer/'],
    ])('keeps the trailing slash of %s in the well-known url', async (credentialIssuer, wellKnownUrl) => {
      expect(await fetchFrom(credentialIssuer, wellKnownUrl)).toEqual([wellKnownUrl])
    })

    test('tries the well-known url without the trailing slash when the metadata is not at the first one', async () => {
      const servedUrl = 'https://issuer.example/.well-known/openid-credential-issuer/tenant'

      expect(await fetchFrom('https://issuer.example/tenant/', servedUrl)).toEqual([`${servedUrl}/`, servedUrl])
    })

    test('tries the legacy well-known url last', async () => {
      const servedUrl = 'https://issuer.example/tenant/.well-known/openid-credential-issuer'

      expect(await fetchFrom('https://issuer.example/tenant/', servedUrl)).toEqual([
        'https://issuer.example/.well-known/openid-credential-issuer/tenant/',
        'https://issuer.example/.well-known/openid-credential-issuer/tenant',
        servedUrl,
      ])
    })
  })
})
