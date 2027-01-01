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

### mDL and EU PID data elements

The elements of the mDL namespace `org.iso.18013.5.1` (ISO/IEC 18013-5 7.2) and of the EU PID namespace `eu.europa.ec.eudi.pid.1` ([PID Rulebook](https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/main/rulebooks/pid/pid-rulebook.md) 3.1) are typed in `addIssuerNamespace` and validated by `sign`, which throws an `InvalidDataElementsError` with an issue for each invalid element:

```typescript
import { DateOnly, Issuer } from '@owf/mdoc'

const issuer = new Issuer('eu.europa.ec.eudi.pid.1', mdocContext).addIssuerNamespace('eu.europa.ec.eudi.pid.1', {
  family_name: 'Mustermann',
  given_name: 'Erika',
  birth_date: new DateOnly('1984-01-26'),
  place_of_birth: { country: 'DE', locality: 'Berlin' },
  nationality: ['DE'],
  issuing_authority: 'DE',
  issuing_country: 'DE',
})
```

An mDL and a PID need all required elements. Another document type can use some elements of these namespaces. Elements that the specification does not define go in a namespace of your own, which takes any element, as every other document type and namespace does.

Received mdocs are not validated against these schemas, as issuers deviate from them and a presentation only has the disclosed elements. Do so yourself if you need it:

```typescript
import { zMdlElements } from '@owf/mdoc'

const result = zMdlElements.partial().safeParse(issuerSigned.getPrettyClaims('org.iso.18013.5.1'))
```

The text of ISO/IEC 18013-5 is not public, so the mDL schema follows the AAMVA mDL Implementation Guidelines and other implementations. Not checked are the codes of `un_distinguishing_sign` and `vehicle_category_code`, whether a country code is assigned, and the content of images and biometric templates.

### Reader authentication

A reader signs each doc request with a `ReaderAuth`, the whole device request with a `ReaderAuthAll` (ISO/IEC 18013-5 second edition 12.5), or both. Only a `ReaderAuthAll` signs the `deviceRequestInfo`, such as the use cases. `IsoMdocDcApi.createRequest` creates them with its `readerAuth` and `readerAuthAll` options. In proximity, only send `readerAuthAll` when `deviceEngagement.capabilities?.readerAuthAllSupport` is true.

`Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` verify both, and return for each doc request:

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
