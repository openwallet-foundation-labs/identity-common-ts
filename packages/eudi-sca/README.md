# @owf/eudi-sca

[![npm version](https://img.shields.io/npm/v/@owf/eudi-sca)](https://npmjs.com/package/@owf/eudi-sca)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

Strong Customer Authentication (SCA) with the EUDI Wallet per **TS12**, for [Identity Common TypeScript](https://github.com/openwallet-foundation-labs/identity-common-ts): fetch the metadata of an SCA credential, find out what to display for the transaction data of a request, and add the SCA response claims to a presentation.

> **⚠️ In progress:** This package does not implement TS12 completely, see [Known limitations](#known-limitations). Breaking changes are possible.

## Installation

```bash
# Using npm
npm install @owf/eudi-sca

# Using pnpm
pnpm add @owf/eudi-sca

# Using yarn
yarn add @owf/eudi-sca
```

## Usage

### Fetch the credential metadata

`parseCredentialMetadataUri` parses the credential issuer metadata with its optional `credential_metadata_uri`. `fetchCredentialMetadata` fetches the signed metadata from there, or from a URL:

```typescript
import { fetchCredentialMetadata, parseCredentialMetadataUri } from '@owf/eudi-sca'

const credentialMetadata = await fetchCredentialMetadata(
  // Throws when the signature does not verify, or the certificate chain is not trusted
  async (x5c, toBeVerified, signature) => verifyWithTrustedChain(x5c, toBeVerified, signature),
  parseCredentialMetadataUri(issuerMetadata)
)
```

The JWT has to have the `typ` `credential-metadata+jwt`, an `exp` in the future and the URL it was fetched from as `credential_metadata_uri`. **The verifier callback has to throw**: a value it returns is ignored. The other parameters are a `fetch`, the language for the `Accept-Language` header, and `fetchLimits` (see `FetchLimits` of `@owf/identity-common`).

### Match transaction data

`matchTransactionDataToTransactionDataType` looks up the `transaction_data` of an OpenID4VP request in the `transaction_data_types` of the credential metadata, and returns the values to show to the user with their type and labels:

```typescript
import { matchTransactionDataToTransactionDataType } from '@owf/eudi-sca'

const toDisplay = matchTransactionDataToTransactionDataType(
  authorizationRequest.transaction_data, // the base64url encoded entries
  credentialMetadata,
  'de' // optional: the preferred locale of the labels
)

for (const [type, claims] of Object.entries(toDisplay)) {
  for (const [name, { value, valueType, display }] of Object.entries(claims)) {
    console.log(type, display?.[0].name ?? name, value, valueType)
  }
}
```

It throws when the metadata has no entry for the type of the transaction data, or when a mandatory claim is missing or does not match its `value_type`. The value types are those of `ValueType`. An entry that is not valid transaction data is skipped.

### Create the response

Both functions take the same options for the response claims, and a context with a `hasher` and `getRandomValues`:

- `createKbJwt` adds the claims to the `KbJwt` of `@sd-jwt/core` passed as `kbJwt`. With `signJws` and `signer` in the context it returns the signed key binding JWT, otherwise the unsigned `KbJwt`.
- `createMdocDeviceResponse` adds the claims to the device namespaces of the `Document` of `@owf/mdoc` passed as `mdoc`, under `eu.europa.ec.eudi.sca.1`, and returns the document.

| Option | Value |
| --- | --- |
| `responseMode` | The response mode of the request |
| `displayLocale` | The locale the transaction was displayed in |
| `amr` | At least two authentication methods the user was authenticated with |
| `transactionData` | The transaction data as in the request |
| `transactionDataHashingAlgorithm` | The algorithm `transactionData` is hashed with |
| `metadataIntegrity`, `requestIntegrity` | The integrity of the credential metadata and of the request |
| `walletInsanceVersion` | The version of the wallet instance, spelled this way in the API |

## Known limitations

- `fetchCredentialMetadata` does not check `iss`, `sub` or the `x5c` chain. The verifier callback has to check the chain.
- `createMdocDeviceResponse` does not sign the device namespaces. Sign them afterwards.
- A URL of the value type `image` is accepted without checking its `#integrity` claim.
- The value types `template:*` are not validated.

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

Signing, verification, hashing and random values are provided as callbacks. If no global `fetch` is available, pass one to `fetchCredentialMetadata`.

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
