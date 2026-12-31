import { type AuthorizationServerMetadata, clientAuthenticationNone, verifyPkce } from '@openid4vc/oauth2'
import { HttpResponse, http } from 'msw'
import { setupServer } from 'msw/node'
import { afterAll, afterEach, beforeAll, describe, expect, test } from 'vitest'
import { callbacks, getSignJwsCallback } from '../../../../oauth2/src/__tests__/util.mjs'
import {
  AuthorizationFlow,
  type CredentialOfferObject,
  createInteractiveAuthorizationCodeResponse,
  createInteractiveAuthorizationOpenid4vpInteraction,
  createInteractiveAuthorizationRedirectToWebInteraction,
  type InteractiveAuthorizationResponse,
  type IssuerMetadataResult,
  Openid4vciClient,
  Openid4vciVersion,
} from '../../index.js'

const server = setupServer()
const issuer = 'https://example.com'
const endpoint = `${issuer}/interactive-authorization`
const redirectUri = 'https://wallet.example.com/callback'

const authorizationServerMetadata: AuthorizationServerMetadata = {
  issuer,
  token_endpoint: `${issuer}/token`,
  authorization_endpoint: `${issuer}/authorize`,
  interactive_authorization_endpoint: endpoint,
  code_challenge_methods_supported: ['S256'],
}
const credentialOffer: CredentialOfferObject = {
  credential_issuer: issuer,
  credential_configuration_ids: ['credential'],
  grants: { authorization_code: {} },
}
const issuerMetadata: IssuerMetadataResult = {
  originalDraftVersion: Openid4vciVersion.V1,
  credentialIssuer: {
    credential_issuer: issuer,
    credential_endpoint: `${issuer}/credential`,
    credential_configurations_supported: {},
  },
  authorizationServers: [authorizationServerMetadata],
  knownCredentialConfigurations: {},
}
const session = { clientId: 'wallet', credentialOffer, issuerMetadata }

const client = new Openid4vciClient({
  callbacks: {
    ...callbacks,
    // Resolved per request, as msw replaces the global fetch after this module is loaded
    fetch: (input, init) => fetch(input, init),
    signJws: getSignJwsCallback([]),
    clientAuthentication: clientAuthenticationNone({ clientId: 'wallet' }),
  },
})

const presentation = (authSession: string) =>
  createInteractiveAuthorizationOpenid4vpInteraction({ authSession, openid4vpRequest: { request: 'jwt' } })
const redirect = (authSession: string) =>
  createInteractiveAuthorizationRedirectToWebInteraction({ authSession, requestUri: 'urn:request:1' })

/** Answers each request with the next response, and returns the requests that the server received. */
function respondWith(...responses: InteractiveAuthorizationResponse[]) {
  const requests: Record<string, string>[] = []
  server.use(
    http.post(endpoint, async ({ request }) => {
      requests.push(Object.fromEntries(new URLSearchParams(await request.text())))
      return HttpResponse.json(responses[requests.length - 1], {
        headers: { 'OAuth-Client-Attestation-Challenge': `challenge-${requests.length}` },
      })
    })
  )
  return requests
}

const initiateAuthorization = () =>
  client.initiateAuthorization({ ...session, redirectUri, state: 'state-1', scope: 'credential' })

// OpenID4VCI 1.1 "Follow-up Request" and "Redirect to Web"
describe('Multi-step interactive authorization', () => {
  beforeAll(() => server.listen())
  afterEach(() => server.resetHandlers())
  afterAll(() => server.close())

  test('continues with the auth_session of the redirect, and with a presentation after it', async () => {
    const requests = respondWith(
      redirect('session-1'),
      presentation('session-3'),
      createInteractiveAuthorizationCodeResponse({ authorizationCode: 'code' })
    )

    const redirectFlow = await initiateAuthorization()
    if (redirectFlow.authorizationFlow !== AuthorizationFlow.Oauth2Redirect) throw new Error('Expected a redirect')
    if (!redirectFlow.pkce) throw new Error('Expected pkce')

    const authorizationResponse = client.parseAndVerifyAuthorizationResponseRedirectUrl({
      url: `${redirectUri}?auth_session=session-2&state=state-1`,
      authorizationServerMetadata,
    })
    if (authorizationResponse.error !== undefined || authorizationResponse.code !== undefined) {
      throw new Error('Expected an auth session')
    }
    expect(authorizationResponse.state).toBe('state-1')

    const presentationFlow = await client.retrieveAuthorizationCodeUsingInteractiveAuthorization({
      ...session,
      authSession: authorizationResponse.auth_session,
      pkce: redirectFlow.pkce,
    })
    expect(presentationFlow).toEqual({
      authorizationFlow: AuthorizationFlow.InteractiveAuthorizationOpenid4vp,
      authorizationServer: issuer,
      openid4vpRequest: { request: 'jwt' },
      authSession: 'session-3',
      pkce: redirectFlow.pkce,
      walletAttestation: { attestationChallenge: 'challenge-2' },
      dpop: undefined,
    })
    if (presentationFlow.authorizationFlow !== AuthorizationFlow.InteractiveAuthorizationOpenid4vp) {
      throw new Error('Expected a presentation')
    }

    const result = await client.retrieveAuthorizationCodeUsingInteractiveAuthorization({
      ...session,
      authSession: presentationFlow.authSession,
      openid4vpResponse: '{"vp_token":{}}',
      pkce: presentationFlow.pkce,
    })
    expect(result).toEqual({ authorizationCode: 'code', dpop: undefined })

    // Each follow-up request only has the most recent auth_session and the parameters of the last interaction
    expect(requests.slice(1)).toEqual([
      { auth_session: 'session-2', code_verifier: redirectFlow.pkce.codeVerifier, client_id: 'wallet' },
      { auth_session: 'session-3', openid4vp_response: '{"vp_token":{}}', client_id: 'wallet' },
    ])
    await verifyPkce({
      codeVerifier: requests[1].code_verifier,
      codeChallenge: requests[0].code_challenge,
      codeChallengeMethod: redirectFlow.pkce.codeChallengeMethod,
      callbacks,
    })
  })

  // https://github.com/openid/OpenID4VCI/issues/696
  test('continues with a redirect after an OpenID4VP error response', async () => {
    const requests = respondWith(
      presentation('session-1'),
      redirect('session-2'),
      createInteractiveAuthorizationCodeResponse({ authorizationCode: 'code' })
    )

    const presentationFlow = await initiateAuthorization()
    if (presentationFlow.authorizationFlow !== AuthorizationFlow.InteractiveAuthorizationOpenid4vp) {
      throw new Error('Expected a presentation')
    }
    expect(presentationFlow.pkce?.codeVerifier).toBeTruthy()

    const redirectFlow = await client.retrieveAuthorizationCodeUsingInteractiveAuthorization({
      ...session,
      authSession: presentationFlow.authSession,
      openid4vpResponse: '{"error":"access_denied"}',
      pkce: presentationFlow.pkce,
    })
    expect(redirectFlow).toEqual({
      authorizationFlow: AuthorizationFlow.Oauth2Redirect,
      authorizationServer: issuer,
      authorizationRequestUrl: `${issuer}/authorize?request_uri=urn%3Arequest%3A1&client_id=wallet`,
      pkce: presentationFlow.pkce,
      walletAttestation: { attestationChallenge: 'challenge-2' },
      dpop: undefined,
    })

    const result = await client.retrieveAuthorizationCodeUsingInteractiveAuthorization({
      ...session,
      authSession: 'session-3',
      pkce: presentationFlow.pkce,
    })
    expect(result.authorizationFlow).toBeUndefined()
    expect(requests[2]).toEqual({
      auth_session: 'session-3',
      code_verifier: presentationFlow.pkce?.codeVerifier,
      client_id: 'wallet',
    })
  })

  test('verifies the iss of a redirect with an auth_session', () => {
    expect(() =>
      client.parseAndVerifyAuthorizationResponseRedirectUrl({
        url: `${redirectUri}?auth_session=session-2&iss=https%3A%2F%2Fother.example.com`,
        authorizationServerMetadata,
      })
    ).toThrow("The 'iss' value in the authorization response does not match")
  })
})
