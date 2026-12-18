# @openid4vc/openid4vci

[![npm version](https://img.shields.io/npm/v/@openid4vc/openid4vci)](https://npmjs.com/package/@openid4vc/openid4vci)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

An implementation of the [OpenID for Verifiable Credential Issuance](https://openid.net/specs/openid-4-verifiable-credential-issuance-1_0.html) specification:

- Authorization Code Flow and Pre-Authorized Code Flow
- Credential format profiles `vc+sd-jwt`, `dc+sd-jwt`, `mso_mdoc`, `jwt_vc_json`, `jwt_vc_json-ld`, and `ldp_vc` (only object validation, no credential implementation)
- Proof type `jwt` and `attestation`
- V1.0 with backwards compatibility for draft 15, draft 14, draft 13 (ID1), and draft 11
- Support presentation during issuance using Authorization Challenge and OpenID4VP
- Create and verify wallet attestations based on attestation-based client authentication
- Resolve and create signed credential issuer metadata

Wallet attestations and key attestations must be signed by an attester that is identified by `x5c`, a federation `trust_chain`, a DID, or another `kid`. Signed credential issuer metadata must be signed by a signer that is identified by `x5c`, a federation `trust_chain`, or a `kid` that is not a DID. The `verifyJws` callback decides whether the signer is trusted, for example by validating the `x5c` chain. For a DID-signed attestation, it must check that the DID belongs to a trusted attester: resolving the DID is not enough, as anyone can create a did:jwk or did:key, or host a did:web. A JWT signed with a key from a `jwk` header is rejected, as whoever created it could choose that key itself.

This package was previously developed in the [oid4vc-ts](https://github.com/openwallet-foundation-labs/oid4vc-ts) repository. The `@openid4vc/*` packages are versioned together, separately from the other packages in this repository.

## Installation

```bash
# Using npm
npm install @openid4vc/openid4vci

# Using pnpm
pnpm add @openid4vc/openid4vci

# Using yarn
yarn add @openid4vc/openid4vci
```

## Usage

```ts
import { Openid4vciClient, Openid4vciIssuer } from '@openid4vc/openid4vci'
```

### Credential Request encryption

Issuers advertise `credential_request_encryption` in their metadata. Clients
provide an `encryptJwe` callback and can opt in with
`credentialRequestEncryption: {}` on `retrieveCredentials` or
`retrieveDeferredCredentials`, optionally selecting an advertised `kid` and `enc`.
Requests are encrypted automatically when required by the issuer or by
response-encryption parameters for V1 or an issuer advertising request encryption.

Issuers provide a `decryptJwe` callback and call the async
`parseCredentialRequest` with `{ credentialRequest, contentType, issuerMetadata }`
or `parseDeferredCredentialRequest` with
`{ deferredCredentialRequest, contentType, issuerMetadata }`.
For `application/json`, deserialize the HTTP body into an object before calling
these methods. For `application/jwt`, pass the raw compact JWE string; the library
decrypts it and JSON-parses the payload. Both paths validate the request object.

The `decryptJwe` callback must return `{ decrypted: false }` for invalid ciphertext,
authentication tags, or key mismatches. Unexpected callback exceptions are reported
as `server_error`. The callback must use the private key corresponding to the
advertised JWK passed to it.

Request and response compression are not supported; `zip` parameters are rejected
and issuers must not advertise compression support.

### Authorization details

The authorization, pushed authorization and token request parsers of
`@openid4vc/oauth2` parse the RFC 9396 `authorization_details` parameter. Issuers
pass it to `parseOpenid4vciAuthorizationDetails(authorizationDetails, issuerMetadata)`
to validate the `openid_credential` authorization details of OpenID4VCI 1.0
Section 5.1.1, then to `getCredentialConfigurationsForAuthorizationDetails` with the
credential configurations they can issue to select the requested ones. Both throw an
`Oauth2ServerErrorResponseError` with `invalid_authorization_details`.

```ts
const authorizationDetails = parseOpenid4vciAuthorizationDetails(
  parsedAccessTokenRequest.accessTokenRequest.authorization_details,
  issuerMetadata
)
const credentialConfigurations = getCredentialConfigurationsForAuthorizationDetails(
  authorizationDetails,
  issuerMetadata.credentialIssuer.credential_configurations_supported
)
```

## Dependencies

- [@openid4vc/oauth2](https://www.npmjs.com/package/@openid4vc/oauth2)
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
