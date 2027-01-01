# @openid4vc/oauth2

[![npm version](https://img.shields.io/npm/v/@openid4vc/oauth2)](https://npmjs.com/package/@openid4vc/oauth2)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

An implementation of the [OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749), including extension specifications:

- [RFC 9101 - The OAuth 2.0 Authorization Framework: JWT-Secured Authorization Request (JAR)](https://datatracker.ietf.org/doc/html/rfc9101)
- [RFC 9126 - OAuth 2.0 Pushed Authorization Requests](https://datatracker.ietf.org/doc/html/rfc9126)
- [OAuth 2.0 for First-Party Applications - Draft 0](https://www.ietf.org/archive/id/draft-ietf-oauth-first-party-apps-00.html)
- [RFC 7636 - Proof Key for Code Exchange by OAuth Public Clients](https://datatracker.ietf.org/doc/html/rfc7636)
- [RFC 9449 - OAuth 2.0 Demonstrating Proof of Possession (DPoP)](https://datatracker.ietf.org/doc/html/rfc9449)
- [RFC 7662 - OAuth 2.0 Token Introspection](https://datatracker.ietf.org/doc/html/rfc7662)
- [RFC 9068 JSON Web Token (JWT) Profile for OAuth 2.0 Access Tokens](https://datatracker.ietf.org/doc/html/rfc9068)
- [RFC 8707 - Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707.html)
- [OAuth 2.0 Attestation-Based Client Authentication](https://www.ietf.org/archive/id/draft-ietf-oauth-attestation-based-client-auth-09.html)
- [RFC 9207 - OAuth 2.0 Authorization Server Issuer Identification](https://www.rfc-editor.org/rfc/rfc9207.html)

A client attestation must be signed by an attester that is identified by `x5c`, a federation `trust_chain`, a DID, or another `kid`. The `verifyJws` callback decides whether the attester is trusted, for example by validating the `x5c` chain. For a DID, it must check that the DID belongs to a trusted attester: resolving the DID is not enough, as anyone can create a did:jwk or did:key, or host a did:web. An attestation signed with a key from a `jwk` header is rejected, as the client could choose that key itself.

When an authorization server responds with `use_attestation_challenge`, or with `use_dpop_nonce` and the `dpop` option is passed, `Oauth2Client` retries the pushed authorization, authorization challenge or token request with the challenge or nonce of the server. A challenge to use next is returned as `attestationChallenge`. Pass it as the `challenge` of `clientAuthenticationClientAttestationJwt` for the next request.

The package does not keep client registrations. An authorization server must check the `redirect_uri` of an authorization request against the redirect URIs registered for the client before it redirects to it, by passing them as `allowedRedirectUris` to the authorization request verification (RFC 9700 Section 4.1.3). It must also store the `redirect_uri` with the authorization code and pass it as `expectedRedirectUri` to `verifyAuthorizationCodeAccessTokenRequest` (RFC 6749 Section 4.1.3). For the `client_credentials` grant it must authenticate the client, unless it requires a client attestation, and check that the client may use the grant (RFC 6749 Sections 4.4.2 and 5.2). `verifyClientCredentialsAccessTokenRequest` only verifies the DPoP proof and client attestation.

This package was previously developed in the [oid4vc-ts](https://github.com/openwallet-foundation-labs/oid4vc-ts) repository. The `@openid4vc/*` packages are versioned together, separately from the other packages in this repository.

## Installation

```bash
# Using npm
npm install @openid4vc/oauth2

# Using pnpm
pnpm add @openid4vc/oauth2

# Using yarn
yarn add @openid4vc/oauth2
```

## Usage

```ts
import { Oauth2AuthorizationServer, Oauth2Client, Oauth2ResourceServer } from '@openid4vc/oauth2'
```

### Handle a request to the authorization endpoint

`parseAuthorizationEndpointRequest` parses the url of the request, and the `type` of the result tells what was sent: `parameters`, a `request_object` or the `request_uri` of a `pushed` authorization request. Another `request_uri` is rejected and never fetched. `verifyAuthorizationEndpointRequest` then checks the request against the redirect URIs registered for the client.

```ts
import { Oauth2AuthorizationEndpointError, Oauth2ServerErrorResponseError } from '@openid4vc/oauth2'

try {
  const parsed = authorizationServer.parseAuthorizationEndpointRequest({ url })

  // For a pushed request, look up the request you stored for the `request_uri`. Reject it if it is unknown or expired.
  const authorizationRequest =
    parsed.type === 'pushed'
      ? await getPushedRequest(parsed.pushedAuthorizationRequest.request_uri)
      : parsed.authorizationRequest
  const client = await getClient(authorizationRequest.client_id)

  const { redirectUri } = await authorizationServer.verifyAuthorizationEndpointRequest({
    authorizationServerMetadata,
    authorizationRequest,
    allowedRedirectUris: client.redirectUris,
    pushedAuthorizationRequest: parsed.type === 'pushed' ? parsed.pushedAuthorizationRequest : undefined,
    authorizationRequestJwt:
      parsed.type === 'request_object'
        ? { jwt: parsed.authorizationRequestJwt, signer: client.requestObjectSigner }
        : undefined,
  })

  // Authenticate the user, and send the authorization response to `redirectUri`
} catch (error) {
  if (error instanceof Oauth2AuthorizationEndpointError && error.redirectUri) {
    // Redirect to `error.redirectUri` with `error.errorResponse` and `error.state`
  } else if (error instanceof Oauth2ServerErrorResponseError) {
    // Show the error to the user, do not redirect
  } else {
    throw error
  }
}
```

The error must not be redirected if the `client_id` or `redirect_uri` is invalid (RFC 6749 Section 4.1.2.1). When parsing fails for another reason, the redirect URI is not verified yet, so `redirectUri` is not set. To send such an error to the client as well, redirect to the `redirect_uri` of `error.unverifiedRequest` only if it is registered for the client with its `client_id`.

A request to the authorization endpoint comes from the browser and does not authenticate the client. The `dpop_jkt` of the request is not verified: store it with the authorization code and require the same key at the token endpoint (RFC 9449 Section 10).

## Dependencies

- [@openid4vc/utils](https://www.npmjs.com/package/@openid4vc/utils)
- [@owf/identity-common](https://www.npmjs.com/package/@owf/identity-common)
- [@owf/jose](https://www.npmjs.com/package/@owf/jose)
- [zod](https://www.npmjs.com/package/zod)

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

The environment must provide an implementation of `URL` and `URLSearchParams`. Platform-specific functionality such as hashing, generating random bytes and signing is provided through callbacks. If no global `fetch` is available in your environment, it also needs to be provided through the callbacks. The `fetch` callback gets what is requested as its third argument, an `Openid4vcFetchType` such as `{ type: 'accessTokenRequest' }`, and every response is read within the `fetchLimits` of the callbacks, 10 MiB per response by default (see `FetchLimits` of `@owf/identity-common`).

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).

## Credits

This library was initially created by [Animo](https://animo.id) as part of the [SPRIN-D EUDI Wallet Prototypes Funke](https://www.sprind.org/en/impulses/challenges/eudi-wallet-prototypes).
