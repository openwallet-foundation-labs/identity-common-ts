# @owf/x509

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

### Patch Changes

- 251f217: `parseCertificate` no longer fails on a certificate whose non-critical `qcStatements` extension contains a QC statement that doesn't match its ETSI EN 319 412-5 schema, such as a QcPDS statement with a `UTF8String` language. The statement is skipped and its id is listed in the new `qcStatements.invalidStatementIds`. A malformed statement in a critical `qcStatements` extension still throws.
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
- 6bcea3c: Add `@owf/x509` for environment agnostic X.509 certificate and CRL parsing, creation, signature verification and revocation checking, and `@owf/eudi-access-certificate` on top of it to parse, validate and create EUDI wallet-relying party access certificates per ETSI TS 119 411-8. Signing and signature verification are callbacks, so private keys are never passed to the libraries.

### Patch Changes

- Updated dependencies [b4105be]
  - @owf/identity-common@0.5.0
