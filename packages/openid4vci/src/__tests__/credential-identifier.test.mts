import { CommonMediaTypes } from '@owf/identity-common'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { getSignJwsCallback, callbacks as partialCallbacks } from '../../../oauth2/src/__tests__/util.mjs'
import {
  type CredentialConfigurationSupportedWithFormats,
  type IssuerMetadataResult,
  Openid4vciClient,
  Openid4vciIssuer,
  Openid4vciVersion,
} from '../index.js'

const server = setupServer()

// Look fetch up on each call, so it reaches the msw interceptor installed in beforeAll
const callbacks = {
  ...partialCallbacks,
  signJws: getSignJwsCallback([]),
  fetch: (...args: Parameters<typeof fetch>) => fetch(...args),
}
const issuer = new Openid4vciIssuer({ callbacks })
const client = new Openid4vciClient({ callbacks })

const credentialConfigurationsSupported = {
  pidSdJwt: {
    format: 'dc+sd-jwt',
    vct: 'https://sd-jwt.com',
    credential_signing_alg_values_supported: ['ES256'],
    cryptographic_binding_methods_supported: ['jwk'],
  },
} satisfies Record<string, CredentialConfigurationSupportedWithFormats>

const credentialIssuerMetadata = issuer.createCredentialIssuerMetadata({
  credential_issuer: 'https://oid4vc-ts-issuer.com',
  credential_endpoint: 'https://oid4vc-ts-issuer.com/credential',
  credential_configurations_supported: credentialConfigurationsSupported,
})

const issuerMetadata = {
  credentialIssuer: credentialIssuerMetadata,
  authorizationServers: [],
  originalDraftVersion: Openid4vciVersion.V1,
  knownCredentialConfigurations: credentialConfigurationsSupported,
} satisfies IssuerMetadataResult

beforeAll(() => server.listen())
afterEach(() => server.resetHandlers())
afterAll(() => server.close())

describe('retrieveCredentials with a credential identifier', () => {
  const captureCredentialRequest = () => {
    const requests: Record<string, unknown>[] = []
    server.resetHandlers(
      http.post(credentialIssuerMetadata.credential_endpoint, async ({ request }) => {
        requests.push((await request.json()) as Record<string, unknown>)
        return HttpResponse.json({ credentials: [{ credential: 'some-credential' }] })
      })
    )
    return requests
  }

  test('sends credential_identifier instead of credential_configuration_id', async () => {
    const requests = captureCredentialRequest()

    await client.retrieveCredentials({
      issuerMetadata,
      accessToken: 'test-access-token',
      credentialConfigurationId: 'pidSdJwt',
      credentialIdentifier: 'pid-identifier-1',
    })

    expect(requests).toHaveLength(1)
    expect(requests[0].credential_identifier).toBe('pid-identifier-1')
    expect(requests[0]).not.toHaveProperty('credential_configuration_id')

    const parsed = await issuer.parseCredentialRequest({
      issuerMetadata,
      credentialRequest: requests[0],
      contentType: CommonMediaTypes.Json,
    })
    expect(parsed.credentialIdentifier).toBe('pid-identifier-1')
  })

  test('sends credential_configuration_id when no credential identifier is passed', async () => {
    const requests = captureCredentialRequest()

    await client.retrieveCredentials({
      issuerMetadata,
      accessToken: 'test-access-token',
      credentialConfigurationId: 'pidSdJwt',
    })

    expect(requests[0].credential_configuration_id).toBe('pidSdJwt')
    expect(requests[0]).not.toHaveProperty('credential_identifier')
  })

  test('still checks the credential configuration id against the issuer metadata', async () => {
    const requests = captureCredentialRequest()

    await expect(
      client.retrieveCredentials({
        issuerMetadata,
        accessToken: 'test-access-token',
        credentialConfigurationId: 'unknown',
        credentialIdentifier: 'pid-identifier-1',
      })
    ).rejects.toThrow()
    expect(requests).toHaveLength(0)
  })

  test('rejects a credential identifier for an issuer below draft 15', async () => {
    const requests = captureCredentialRequest()

    await expect(
      client.retrieveCredentials({
        issuerMetadata: { ...issuerMetadata, originalDraftVersion: Openid4vciVersion.Draft14 },
        accessToken: 'test-access-token',
        credentialConfigurationId: 'pidSdJwt',
        credentialIdentifier: 'pid-identifier-1',
      })
    ).rejects.toThrow('Requesting credentials based on credential identifier is not supported')
    expect(requests).toHaveLength(0)
  })
})
