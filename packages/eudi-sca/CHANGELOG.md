# @owf/eudi-sca

## 0.10.0

### Minor Changes

- f9ae252: **Breaking:** `createKbJwt` signs the key binding JWT when its context has `signJws` and `signer`, a `SignJwsCallback` and `JwsSigner` of `@owf/jose`, instead of a `signer` function. A key binding JWT without a payload is no longer rejected up front: its missing `iat`, `aud`, `nonce` and `sd_hash` are reported when it is signed.

### Patch Changes

- Updated dependencies [d553285]
- Updated dependencies [971993a]
- Updated dependencies [469f4d5]
- Updated dependencies [b60103d]
- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
- Updated dependencies [44eb7f3]
- Updated dependencies [5524896]
- Updated dependencies [5524896]
- Updated dependencies [a69fc72]
- Updated dependencies [05ba84a]
- Updated dependencies [a198d9e]
- Updated dependencies [e68f29c]
- Updated dependencies [5bb8dc6]
- Updated dependencies [f9ae252]
- Updated dependencies [469f4d5]
  - @owf/mdoc@0.13.0
  - @owf/crypto@0.13.0
  - @openid4vc/openid4vci@0.13.0
  - @owf/identity-common@0.13.0
  - @sd-jwt/core@0.26.0

## 0.9.0

### Patch Changes

- Updated dependencies [a301134]
- Updated dependencies [1e3c45b]
- Updated dependencies [620dce6]
- Updated dependencies [d1219be]
- Updated dependencies [d1219be]
- Updated dependencies [5cae772]
- Updated dependencies [1276382]
- Updated dependencies [d1219be]
- Updated dependencies [1c36ed7]
- Updated dependencies [d31460d]
- Updated dependencies [1c36ed7]
  - @owf/identity-common@0.12.0
  - @owf/crypto@0.12.0
  - @owf/mdoc@0.12.0
  - @openid4vc/openid4vci@0.12.0
  - @sd-jwt/core@0.25.2

## 0.8.0

### Patch Changes

- Updated dependencies [1d58089]
- Updated dependencies [1d58089]
- Updated dependencies [ee6339a]
- Updated dependencies [1d58089]
- Updated dependencies [a2fdf7b]
- Updated dependencies [be109ee]
- Updated dependencies [765a3b6]
- Updated dependencies [8fc034f]
- Updated dependencies [d40693e]
- Updated dependencies [9087be0]
  - @owf/mdoc@0.11.0
  - @owf/identity-common@0.9.0
  - @openid4vc/openid4vci@0.11.0
  - @owf/crypto@0.9.0
  - @sd-jwt/core@0.25.1

## 0.7.0

### Minor Changes

- 0f663bf: `fetchCredentialMetadata` reads the response within 10 MiB, or the `credentialMetadata` limit of its new `fetchLimits` parameter (see `FetchLimits` of `@owf/identity-common`). Before, it read a response of any size. Its `customFetcher` gets `{ type: 'credentialMetadata' }` as its third argument.
- 04cfd04: Error classes are named `FooError` and zod schemas `zFoo` in all packages.
  
  **Breaking:** `*Exception` is renamed to `*Error`, e.g. `IdentityException` to `IdentityError`, `SDJWTException` to `SdJwtError`, `JwtTimeClaimException` to `JwtTimeClaimError`, `X509Exception` to `X509Error` and `SLException` to `StatusListError`. The `name` of the errors changes with it. Zod schemas are renamed from `FooSchema` (or `fooSchema`) to `zFoo`, e.g. `TypeMetadataFormatSchema` to `zTypeMetadataFormat`, `SchemaMetaSchema` to `zSchemaMeta`, `issuerSignedItemSchema` to `zIssuerSignedItem` and `Iso4217CurrencyCode` to `zIso4217CurrencyCode`.

### Patch Changes

- 25c7506: `fetchCredentialMetadata` rejects expired credential metadata. The `exp` check compared seconds as milliseconds, so it never failed, and whoever serves the metadata could replay an old version of it, including the transaction data types and labels shown for SCA confirmation.
- Updated dependencies [90614a9]
- Updated dependencies [c3e5919]
- Updated dependencies [8db5da6]
- Updated dependencies [0060df2]
- Updated dependencies [0f663bf]
- Updated dependencies [ebd0b4b]
- Updated dependencies [21cd668]
- Updated dependencies [ec2ed51]
- Updated dependencies [ec2ed51]
- Updated dependencies [0f663bf]
- Updated dependencies [3127af9]
- Updated dependencies [f6d2c57]
- Updated dependencies [3127af9]
- Updated dependencies [946d9af]
- Updated dependencies [21cd668]
- Updated dependencies [5441d63]
- Updated dependencies [25c7506]
- Updated dependencies [0060df2]
- Updated dependencies [0060df2]
- Updated dependencies [0f663bf]
- Updated dependencies [0060df2]
- Updated dependencies [755e2eb]
- Updated dependencies [0060df2]
- Updated dependencies [0060df2]
- Updated dependencies [c3e5919]
- Updated dependencies [ec2ed51]
- Updated dependencies [cb487f1]
- Updated dependencies [5fff735]
- Updated dependencies [04cfd04]
  - @sd-jwt/core@0.25.0
  - @openid4vc/openid4vci@0.10.0
  - @owf/crypto@0.8.0
  - @owf/identity-common@0.8.0
  - @owf/mdoc@0.10.0

## 0.6.0

### Patch Changes

- Updated dependencies [9886bc1]
- Updated dependencies [747a242]
- Updated dependencies [086982b]
- Updated dependencies [23f227b]
  - @openid4vc/openid4vci@0.9.2
  - @owf/mdoc@0.9.3
  - @owf/identity-common@0.7.0
  - @owf/crypto@0.7.0
  - @sd-jwt/core@0.24.2

## 0.5.4

### Patch Changes

- Updated dependencies [13a53dc]
- Updated dependencies [33576aa]
- Updated dependencies [b74d901]
- Updated dependencies [260114a]
  - @owf/crypto@0.6.2
  - @openid4vc/openid4vci@0.9.1
  - @sd-jwt/core@0.24.1
  - @owf/identity-common@0.6.2

## 0.5.3

### Patch Changes

- Updated dependencies [bf9b7c8]
- Updated dependencies [d8538f7]
- Updated dependencies [aede3c4]
- Updated dependencies [bf9b7c8]
- Updated dependencies [34bd5c9]
  - @owf/identity-common@0.6.1
  - @openid4vc/openid4vci@0.9.0
  - @owf/mdoc@0.9.2
  - @owf/crypto@0.6.1
  - @sd-jwt/core@0.24.0

## 0.5.2

### Patch Changes

- @owf/crypto@0.6.0
  - @owf/identity-common@0.6.0
  - @openid4vc/openid4vci@0.8.2
  - @owf/mdoc@0.9.1
  - @sd-jwt/core@0.23.2

## 0.5.1

### Patch Changes

- Updated dependencies [4ae057c]
- Updated dependencies [5b19cc4]
- Updated dependencies [448143e]
  - @openid4vc/openid4vci@0.8.1
  - @owf/mdoc@0.9.0
  - @sd-jwt/core@0.23.1

## 0.5.0

### Minor Changes

- b4105be: Drop the CommonJS build from all packages; only ESM is now published. All environments targeted by this library support ESM natively. This removes the dual-package hazard that caused `instanceof` checks to fail in Metro/Hermes and similar single-module-system runtimes.

### Patch Changes

- Updated dependencies [b4105be]
- Updated dependencies [3f5adbd]
- Updated dependencies [93f6eff]
- Updated dependencies [6d8e998]
- Updated dependencies [b7002dd]
  - @owf/crypto@0.5.0
  - @owf/identity-common@0.5.0
  - @sd-jwt/core@0.23.0
  - @openid4vc/openid4vci@0.8.0
  - @owf/mdoc@0.8.3

## 0.4.2

### Patch Changes

- Updated dependencies [c6a2562]
- Updated dependencies [736fc56]
- Updated dependencies [1dd14dc]
- Updated dependencies [b020b40]
- Updated dependencies [1cd910e]
- Updated dependencies [3b15c07]
  - @openid4vc/openid4vci@0.7.0
  - @sd-jwt/core@0.22.0
  - @owf/mdoc@0.8.2
  - @owf/crypto@0.4.2
  - @owf/identity-common@0.4.2

## 0.4.1

### Patch Changes

- Updated dependencies [89bd296]
- Updated dependencies [2a28c82]
- Updated dependencies [28fb188]
- Updated dependencies [833bfbc]
- Updated dependencies [a7b5b83]
  - @owf/mdoc@0.8.1
  - @openid4vc/openid4vci@0.6.0
  - @sd-jwt/core@0.21.1
  - @owf/crypto@0.4.1
  - @owf/identity-common@0.4.1

## 0.4.0

### Patch Changes

- 83900b6: Depend on `@owf/mdoc` from this repository. `createMdocDeviceResponse` now adds the SCA device namespace with `DeviceNamespaces.setDeviceNamespace`, so the namespace is also encoded when the device namespaces of the mdoc were decoded, as `@owf/mdoc` encodes decoded structures with the bytes they were received as until they are modified.
- edfc2b5: Depend on `@openid4vc/openid4vci` from this repository.
- 65a7173: Depend on `@sd-jwt/core` from this repository, and take the `Signer` type from `@owf/identity-common` instead of the deprecated `@sd-jwt/types` package.
- 65a7173: Build all base64, base64url, UTF-8 and JSON encoding on a single implementation in `@owf/identity-common`.
  
  - `base64` and `base64url` share one codec. Decoding input with an impossible length (a single trailing character) now throws instead of returning a corrupt byte.
  - `stringToBytes` and `bytesToString` use `TextEncoder` and `TextDecoder`, which must now be available in the environment (see the React Native notes in the README). `bytesToString` and `base64urlDecode` accept `{ fatal: true }` to throw on invalid UTF-8 instead of replacing it.
  - `base64urlDecodeJson` and `decodeJwt` build on these layers.
  
  `@owf/crypto`, `@owf/eudi-jades`, `@owf/eudi-sca` and `@owf/token-status-list` use these functions instead of their own `TextEncoder`, `TextDecoder` and `JSON.parse` calls. JSON decoded from base64url (JAdES headers and `etsiU` values, transaction data, and status list token payloads) is now strict about UTF-8.
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [b7e7f15]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [5934a14]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [edfc2b5]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [83900b6]
- Updated dependencies [65a7173]
- Updated dependencies [83900b6]
- Updated dependencies [65a7173]
- Updated dependencies [83900b6]
- Updated dependencies [65a7173]
- Updated dependencies [83900b6]
  - @owf/mdoc@0.8.0
  - @owf/identity-common@0.4.0
  - @openid4vc/openid4vci@0.5.6
  - @sd-jwt/core@0.21.0
  - @owf/crypto@0.4.0

## 0.3.2

### Patch Changes

- @owf/crypto@0.3.2
- @owf/identity-common@0.3.2

## 0.3.1

### Patch Changes

- @owf/crypto@0.3.1
- @owf/identity-common@0.3.1

## 0.3.0

### Minor Changes

- eff25c4: remove export from dependencies

### Patch Changes

- Updated dependencies [353df0c]
  - @owf/identity-common@0.3.0
  - @owf/crypto@0.3.0

## 0.2.0

### Patch Changes

- b79d4ba: align package json for export
- 4b5c1fc: fix index file for export
- 293e5ec: Also include commonjs builds
- Updated dependencies [b79d4ba]
- Updated dependencies [7ef6497]
- Updated dependencies [f50ec6e]
- Updated dependencies [293e5ec]
- Updated dependencies [6bd9c63]
  - @owf/identity-common@0.2.0
  - @owf/crypto@0.2.0
