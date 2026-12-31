# @owf/mdoc

[![npm version](https://img.shields.io/npm/v/@owf/mdoc)](https://npmjs.com/package/@owf/mdoc)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

Implementation of [ISO/IEC 18013-5](https://www.iso.org/standard/69084.html) mDOC and mDL (mobile driving licence) documents for Node.js, browsers and React Native. Issue, hold, present and verify [CBOR encoded](https://cbor.io/) documents, including the presentation flows of ISO/IEC 18013-7 and OpenID4VP.

This package was previously developed in the [mdoc-ts](https://github.com/openwallet-foundation-labs/mdoc-ts) repository. It is versioned separately from the other `@owf/*` packages.

## Installation

```bash
# Using npm
npm install @owf/mdoc

# Using pnpm
pnpm add @owf/mdoc

# Using yarn
yarn add @owf/mdoc
```

## Usage

The `Issuer`, `Holder` and `Verifier` classes cover issuing, presenting and verifying mDOCs. Cryptographic operations, X.509 certificate handling and `fetch` are provided through an `MdocContext`. Its `fetch` gets `{ type: 'statusList' }` or `{ type: 'identifierList' }` as its third argument, and the responses are read within its `fetchLimits`, 16 MiB each by default (see `FetchLimits` of `@owf/identity-common`). See the [tests](https://github.com/openwallet-foundation-labs/identity-common-ts/tree/main/packages/mdoc/src/__tests__) for complete flows, and an example `MdocContext` in [`context.ts`](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/packages/mdoc/src/__tests__/context.ts).

A device MAC (ISO/IEC 18013-5 9.1.3.5) is created and verified with `crypto.deviceMac` of the context. It gets the `CoseKey` passed to the library, so the device key and the ephemeral reader key can stay in a key management system.

### Verification

The `verify` methods throw a `VerificationError` when a check fails. Its `issues` are all checks that failed, each with a `code`, the `path` of what it is about and a `context` typed by its code. Each has a `safe` counterpart, which returns the issues instead:

| Throws | Returns the issues |
| --- | --- |
| `Verifier.verifyDeviceResponse` | `Verifier.safeVerifyDeviceResponse` |
| `Holder.verifyIssuerSigned` | `Holder.safeVerifyIssuerSigned` |
| `Holder.verifyDeviceRequest` | `Holder.safeVerifyDeviceRequest` |
| `IsoMdocDcApi.parseRequest` | `IsoMdocDcApi.safeParseRequest` |
| `IsoMdocDcApi.verifyResponse` | `IsoMdocDcApi.safeVerifyResponse` |
| `verify` of `DeviceResponse`, `IssuerSigned`, `IssuerAuth`, `DeviceAuth` and `ReaderAuth` | `safeVerify` |

```typescript
import { Verifier } from '@owf/mdoc'

const { valid, issues, documents } = await Verifier.safeVerifyDeviceResponse(
  { deviceResponse, deviceRequest, sessionTranscript, trustedCertificates },
  mdocContext
)

if (!valid) {
  for (const issue of issues) {
    if (issue.code === 'status_not_valid') console.log('Revoked or suspended:', issue.context.status)
    else console.log(issue.severity, issue.code, issue.path, issue.message)
  }
}
```

Always check `valid` of a `safe` method before you use the result. `verifyResponse` and `safeVerifyResponse` have it in `verificationResult`. Each entry of `documents` has the `valid` and `issues` of that document. The codes are the ones of `MDOC_VERIFICATION_CODES`, and the common codes of [`@owf/identity-common`](../identity-common), such as `untrusted_signer`, `invalid_signature`, `expired` or `fetch_failed`.

An issue with the `severity` `warning` does not make the result invalid, such as `unrequested_elements` for a document that discloses more than requested. The `verify` methods return the warnings as `issues` too. Input that can't be decoded and errors of the `GetTrustedReaderCertificatesCallback` are thrown by both.

The status of a document that fails another check is not fetched (Token Status List Section 8.3), so its issues don't tell whether it is revoked.

### Reader authentication

A reader signs each doc request with a `ReaderAuth`, the whole device request with a `ReaderAuthAll` (ISO/IEC 18013-5 second edition 12.5), or both. Only a `ReaderAuthAll` signs the `deviceRequestInfo`, such as the use cases. `IsoMdocDcApi.createRequest` creates them with its `readerAuth` and `readerAuthAll` options. In proximity, only send `readerAuthAll` when `deviceEngagement.capabilities?.readerAuthAllSupport` is true.

`Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` verify both, and return for each doc request the properties below. They throw when one of the readers is not trusted, so to answer only the doc requests of a trusted reader, use `safeVerifyDeviceRequest` or `safeParseRequest`.

- `trustedReaderCertificateChain`: the chain of a trusted reader that signed the doc request, with either kind of signature.
- `trustedReaderAuthAllCertificateChain`: the chain of a trusted reader that signed the whole device request. Without it, don't rely on the `deviceRequestInfo` to come from a trusted reader.

Every signature that is present has to be valid. When more than one covers a doc request, it is enough that one of their readers is trusted, as a reader can sign with a certificate per trust framework.

## Dependencies

- [@owf/cose](https://www.npmjs.com/package/@owf/cose)
- [@owf/identity-common](https://www.npmjs.com/package/@owf/identity-common)
- [@owf/token-status-list](https://www.npmjs.com/package/@owf/token-status-list)
- [zod](https://www.npmjs.com/package/zod)

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

A global `TextEncoder` and `TextDecoder` must be available. See the [React Native notes](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/packages/identity-common/README.md#react-native) if you need a polyfill.

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).

## Credits

Thanks to:

- [auth0/mdl](https://github.com/auth0-lab/mdl) for the mdl implementation on which this package is based.
- [auer-martin](https://github.com/auer-martin) for removing Node.js dependencies and providing a pluggable crypto interface.
