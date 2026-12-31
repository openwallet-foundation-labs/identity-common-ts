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

    const issuerWithSlash = 'https://issuer.example/tenant/'
    const urlWithoutSlash = 'https://issuer.example/.well-known/openid-credential-issuer/tenant'
    const urlWithSlash = `${urlWithoutSlash}/`

    test.each([
      ['a 403', () => new HttpResponse(null, { status: 403 })],
      ['an HTML page', () => HttpResponse.html('<html></html>')],
    ])('tries the well-known url without the trailing slash when the first one returns %s', async (_, respond) => {
      const requestedUrls: string[] = []
      server.resetHandlers(
        http.get('https://issuer.example/*', ({ request }) => {
          requestedUrls.push(request.url)
          return request.url === urlWithSlash
            ? respond()
            : HttpResponse.json({ ...credentialIssuerMetadata, credential_issuer: issuerWithSlash })
        })
      )

      const result = await fetchCredentialIssuerMetadata(issuerWithSlash, { callbacks: { fetch } })

      expect(result?.credentialIssuerMetadata.credential_issuer).toEqual(issuerWithSlash)
      expect(requestedUrls).toEqual([urlWithSlash, urlWithoutSlash])
    })

    test.each([
      ['invalid metadata', () => HttpResponse.json({}), `Validation of metadata from '${urlWithSlash}' failed`],
      [
        'the metadata of another issuer',
        () => HttpResponse.json({ ...credentialIssuerMetadata, credential_issuer: 'https://issuer.example' }),
        `metadata at '${urlWithSlash}' does not match`,
      ],
    ])('throws when the well-known url with the trailing slash returns %s', async (_, respond, message) => {
      const requestedUrls: string[] = []
      server.resetHandlers(
        http.get('https://issuer.example/*', ({ request }) => {
          requestedUrls.push(request.url)
          return request.url === urlWithSlash
            ? respond()
            : HttpResponse.json({ ...credentialIssuerMetadata, credential_issuer: issuerWithSlash })
        })
      )

      await expect(fetchCredentialIssuerMetadata(issuerWithSlash, { callbacks: { fetch } })).rejects.toThrow(message)
      expect(requestedUrls).toEqual([urlWithSlash])
    })

    test.each([
      [404, urlWithSlash, 403],
      [500, urlWithoutSlash, 500],
    ])(
      'throws the error of the url that failed when the other urls return a %s',
      async (status, failedUrl, failedStatus) => {
        server.resetHandlers(
          http.get(
            'https://issuer.example/*',
            ({ request }) => new HttpResponse(null, { status: request.url === urlWithSlash ? 403 : status })
          )
        )

        await expect(fetchCredentialIssuerMetadata(issuerWithSlash, { callbacks: { fetch } })).rejects.toThrow(
          `Fetching well known metadata from '${failedUrl}' resulted in an unsuccessful response with status '${failedStatus}'.`
        )
      }
    )
  })
})
