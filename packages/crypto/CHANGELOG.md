# @owf/crypto

## 0.13.0

### Minor Changes

- 469f4d5: Every error of `@owf/crypto` and `@owf/x509` has an issue with a specific code. `CryptoError` and `X509Error` are typed by these issues, and `CryptoValidationIssue` and `X509ValidationIssue` are exported.
  
  `@owf/crypto`:
  
  - A hash algorithm other than SHA-256, SHA-384 and SHA-512 is `unsupported`.
  - A string without the PEM block that is asked for is `invalid_format` with the `format` `pem`.
  - An AES key or block that `getAesBlockEncrypter` can't use is `invalid_argument`, with the `argument` `key` or `block`.
  
  `@owf/x509`:
  
  - Input that is not a certificate or CRL is `invalid_format` with the `format` `pem`, `base64`, `der`, `certificate` or `crl`, and the parse error as `cause`. An extension that does not decode is `invalid_format` at `['extensions', <name>]`, and a second instance of an extension is `not_allowed` at `['extensions', <oid>]`.
  - A template value that `prepareCertificate`, `prepareCrl` or `assembleCertificate` can't use is `invalid_argument` with the `argument`, such as `serialNumber`, `notAfter`, `subject`, `extensions`, `crlNumber`, `nextUpdate` or `signature`. An issuer certificate or SPKI that does not parse is `invalid_format` at `['issuerCertificate']` or `['subjectPublicKey']`.
  - A signature algorithm, key type or curve the package does not implement is `unsupported`.

### Patch Changes

- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
  - @owf/identity-common@0.13.0

## 0.12.0

### Minor Changes

- a301134: Every error class takes its options the same way: `new FooError(message, { details, cause, issues })`. `IdentityError` keeps them, so no error class declares them itself, and its message defaults to the name of the class. For `Oauth2Error` and `Openid4vciError` that replaces `Unknown error occurred.`, and for `OpenidFederationError` an empty message. `IdentityError` is typed by its `Issue` type parameter, its message lists the errors among the issues, and `findIssue(code)` moved to it from `ValidationError`.
  
  `X509Error`, and the `StatusListError` of a status list CWT that does not decode or verify, have the error they were thrown for as `cause` instead of as `details`.
  
  **Breaking:** `IdentityError`, `IdentityCommonError`, `CryptoError`, `X509Error`, `StatusListError`, `AccessCertificateError`, `SchemaMetaError`, `JadesError` and `LoteError` take `details` as an option: `new X509Error(message, { details })` instead of `new X509Error(message, details)`. `PolicyValidationError` and `PolicyOperatorMergeError` take `{ details }` too. `ValidationError` and `CwtClaimVerificationError` take their issues as an option: `new ValidationError(message, { issues })` instead of `new ValidationError(message, issues)`. The `ErrorClass` of `parseWithErrorHandling` gets them the same way. `OpenidFederationError` takes `{ cause }` as its third argument instead of the cause itself.
- 1e3c45b: `sha256`, `sha384`, `sha512`, `hasher` and `integrity` accept a `Uint8Array` as well as a `string` or `ArrayBuffer`, and hash only the array's own bytes, also for a subarray or a Node.js `Buffer`.

### Patch Changes

- Updated dependencies [a301134]
- Updated dependencies [620dce6]
- Updated dependencies [1c36ed7]
- Updated dependencies [d31460d]
  - @owf/identity-common@0.12.0

## 0.9.0

### Patch Changes

- Updated dependencies [ee6339a]
  - @owf/identity-common@0.9.0

## 0.8.0

### Minor Changes

- 04cfd04: Error classes are named `FooError` and zod schemas `zFoo` in all packages.
  
  **Breaking:** `*Exception` is renamed to `*Error`, e.g. `IdentityException` to `IdentityError`, `SDJWTException` to `SdJwtError`, `JwtTimeClaimException` to `JwtTimeClaimError`, `X509Exception` to `X509Error` and `SLException` to `StatusListError`. The `name` of the errors changes with it. Zod schemas are renamed from `FooSchema` (or `fooSchema`) to `zFoo`, e.g. `TypeMetadataFormatSchema` to `zTypeMetadataFormat`, `SchemaMetaSchema` to `zSchemaMeta`, `issuerSignedItemSchema` to `zIssuerSignedItem` and `Iso4217CurrencyCode` to `zIso4217CurrencyCode`.

### Patch Changes

- 8db5da6: `parseCertificateChain`, `parseCertificate` and `pemToDer` find the PEM boundaries of RFC 7468 Section 2 in linear time. Input with many `-----BEGIN` lines and no `-----END` line took quadratic time before. The accepted input does not change.
- Updated dependencies [0f663bf]
- Updated dependencies [ebd0b4b]
- Updated dependencies [21cd668]
- Updated dependencies [ec2ed51]
- Updated dependencies [ec2ed51]
- Updated dependencies [cb487f1]
- Updated dependencies [5fff735]
- Updated dependencies [04cfd04]
  - @owf/identity-common@0.8.0

## 0.7.0

### Patch Changes

- Updated dependencies [23f227b]
  - @owf/identity-common@0.7.0

## 0.6.2

### Patch Changes

- 13a53dc: Add `getAesBlockEncrypter`, which encrypts single 16-byte blocks with AES using Web Crypto. Pass it as `encryptBlock` to `FeistelStatusListIndexAllocator` from `@owf/token-status-list`.
- @owf/identity-common@0.6.2

## 0.6.1

### Patch Changes

- Updated dependencies [bf9b7c8]
  - @owf/identity-common@0.6.1

## 0.6.0

### Patch Changes

- @owf/identity-common@0.6.0

## 0.5.0

### Minor Changes

- b4105be: Drop the CommonJS build from all packages; only ESM is now published. All environments targeted by this library support ESM natively. This removes the dual-package hazard that caused `instanceof` checks to fail in Metro/Hermes and similar single-module-system runtimes.

### Patch Changes

- Updated dependencies [b4105be]
  - @owf/identity-common@0.5.0

## 0.4.2

### Patch Changes

- @owf/identity-common@0.4.2

## 0.4.1

### Patch Changes

- @owf/identity-common@0.4.1

## 0.4.0

### Patch Changes

- 65a7173: Build all base64, base64url, UTF-8 and JSON encoding on a single implementation in `@owf/identity-common`.
  
  - `base64` and `base64url` share one codec. Decoding input with an impossible length (a single trailing character) now throws instead of returning a corrupt byte.
  - `stringToBytes` and `bytesToString` use `TextEncoder` and `TextDecoder`, which must now be available in the environment (see the React Native notes in the README). `bytesToString` and `base64urlDecode` accept `{ fatal: true }` to throw on invalid UTF-8 instead of replacing it.
  - `base64urlDecodeJson` and `decodeJwt` build on these layers.
  
  `@owf/crypto`, `@owf/eudi-jades`, `@owf/eudi-sca` and `@owf/token-status-list` use these functions instead of their own `TextEncoder`, `TextDecoder` and `JSON.parse` calls. JSON decoded from base64url (JAdES headers and `etsiU` values, transaction data, and status list token payloads) is now strict about UTF-8.
- Updated dependencies [b7e7f15]
- Updated dependencies [5934a14]
- Updated dependencies [65a7173]
- Updated dependencies [65a7173]
  - @owf/identity-common@0.4.0

## 0.3.2

### Patch Changes

- @owf/identity-common@0.3.2

## 0.3.1

### Patch Changes

- @owf/identity-common@0.3.1

## 0.3.0

### Patch Changes

- Updated dependencies [353df0c]
  - @owf/identity-common@0.3.0

## 0.2.0

### Minor Changes

- 7ef6497: Migrate reusable packages from sd-jwt-js

  - **@owf/identity-common**: Add shared types (JwtPayload, Signer, Verifier, Hasher, etc.), base64url utilities, and JWT decoding
  - **@owf/crypto**: Add Web Crypto API wrappers (ES256/384/512 key generation, signing, verification) and SHA-256/384/512 hash functions
  - **@owf/token-status-list**: Add core StatusList class with bitstring compression/decompression (1/2/4/8-bit), JWT transport layer, and CWT/CBOR transport layer for Token Status Lists (draft-ietf-oauth-status-list)

- 6bd9c63: add package for attestation schema handling for rulebooks

### Patch Changes

- b79d4ba: align package json for export
- f50ec6e: add lote package

  add package-specific exception classes (`CryptoException`, `LoTEException`, `IdentityCommonException`) extending a shared `IdentityException` base class in `@owf/identity-common`, replacing plain `Error` throws across all packages. Refactor `SLException` to also extend `IdentityException`.

- 293e5ec: Also include commonjs builds
- Updated dependencies [b79d4ba]
- Updated dependencies [7ef6497]
- Updated dependencies [f50ec6e]
- Updated dependencies [293e5ec]
  - @owf/identity-common@0.2.0

## 0.1.0

### Minor Changes

- 7ef6497: Migrate reusable packages from sd-jwt-js

  - **@owf/identity-common**: Add shared types (JwtPayload, Signer, Verifier, Hasher, etc.), base64url utilities, and JWT decoding
  - **@owf/crypto**: Add Web Crypto API wrappers (ES256/384/512 key generation, signing, verification) and SHA-256/384/512 hash functions
  - **@owf/token-status-list**: Add core StatusList class with bitstring compression/decompression (1/2/4/8-bit), JWT transport layer, and CWT/CBOR transport layer for Token Status Lists (draft-ietf-oauth-status-list)

### Patch Changes

- f50ec6e: add lote package

  add package-specific exception classes (`CryptoException`, `LoTEException`, `IdentityCommonException`) extending a shared `IdentityException` base class in `@owf/identity-common`, replacing plain `Error` throws across all packages. Refactor `SLException` to also extend `IdentityException`.

- Updated dependencies [7ef6497]
- Updated dependencies [f50ec6e]
  - @owf/identity-common@0.1.0
