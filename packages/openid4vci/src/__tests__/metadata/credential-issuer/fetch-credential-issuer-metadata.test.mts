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

  test('tries the legacy well-known url when the request to the first one times out', async () => {
    server.resetHandlers(
      http.get('https://issuer.example/tenant/.well-known/openid-credential-issuer', () =>
        HttpResponse.json(credentialIssuerMetadata)
      )
    )
    const timeout = new DOMException('The operation was aborted due to timeout', 'TimeoutError')

    const result = await fetchCredentialIssuerMetadata(credentialIssuer, {
      callbacks: {
        fetch: (input, init) =>
          input === 'https://issuer.example/.well-known/openid-credential-issuer/tenant'
            ? Promise.reject(timeout)
            : fetch(input, init),
      },
    })

    expect(result?.credentialIssuerMetadata.credential_issuer).toEqual(credentialIssuer)
  })
})
