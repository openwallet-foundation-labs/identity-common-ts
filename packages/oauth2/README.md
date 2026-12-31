# @openid4vc/oauth2

[![npm version](https://img.shields.io/npm/v/@openid4vc/oauth2)](https://npmjs.com/package/@openid4vc/oauth2)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

An implementation of the [OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749), including extension specifications:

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

A server that requires a nonce or challenge passes the one the client must use now as `expectedNonce` of `dpop` or `expectedChallenge` of `clientAttestation` to the verification of a request, also when the client did not send one. A request without it is rejected with `use_dpop_nonce` or `use_attestation_challenge`. Add the `headers` of the thrown `Oauth2ServerErrorResponseError` or `Oauth2ResourceUnauthorizedError` to the error response, as they have the nonce or challenge for the client to retry with (RFC 9449 Sections 8 and 9). Generating the values and rotating them is up to the server.

When a request does not validate, the `errorResponse` of the thrown `Oauth2ServerErrorResponseError` tells the client why in `owf_validation_issues`, an extension with a vendor prefix (RFC 6749 Section 8.2):

```json
{
  "error": "invalid_request",
  "error_description": "Error occurred during validation of authorization request.",
  "owf_validation_issues": [{ "code": "missing_value", "path": ["grant_type"] }]
}
```

The `code` is a stable code, mostly one of `SCHEMA_VALIDATION_CODES` of `@owf/identity-common`. The `path` ends before the first key that the request chose itself, and is absent when the location is not known. When the request must match one of several alternatives, `branches` has the issues of each. The response has no keys or values of the request in it. Those are only in the message of the error, which should not be sent. At most five issues are listed at each level. To create such an error for your own schema, use `Oauth2ServerErrorResponseError.fromValidationIssues(errorResponse, issues, { schema })`.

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
