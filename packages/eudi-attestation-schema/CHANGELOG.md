# @owf/eudi-attestation-schema

## 0.10.0

### Patch Changes

- Updated dependencies [469f4d5]
- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
- Updated dependencies [f9ae252]
- Updated dependencies [2db1169]
- Updated dependencies [469f4d5]
- Updated dependencies [f9ae252]
- Updated dependencies [f9ae252]
  - @owf/crypto@0.13.0
  - @owf/identity-common@0.13.0
  - @sd-jwt/sd-jwt-vc@0.26.0

## 0.9.0

### Minor Changes

- a301134: Every error class takes its options the same way: `new FooError(message, { details, cause, issues })`. `IdentityError` keeps them, so no error class declares them itself, and its message defaults to the name of the class. For `Oauth2Error` and `Openid4vciError` that replaces `Unknown error occurred.`, and for `OpenidFederationError` an empty message. `IdentityError` is typed by its `Issue` type parameter, its message lists the errors among the issues, and `findIssue(code)` moved to it from `ValidationError`.
  
  `X509Error`, and the `StatusListError` of a status list CWT that does not decode or verify, have the error they were thrown for as `cause` instead of as `details`.
  
  **Breaking:** `IdentityError`, `IdentityCommonError`, `CryptoError`, `X509Error`, `StatusListError`, `AccessCertificateError`, `SchemaMetaError`, `JadesError` and `LoteError` take `details` as an option: `new X509Error(message, { details })` instead of `new X509Error(message, details)`. `PolicyValidationError` and `PolicyOperatorMergeError` take `{ details }` too. `ValidationError` and `CwtClaimVerificationError` take their issues as an option: `new ValidationError(message, { issues })` instead of `new ValidationError(message, issues)`. The `ErrorClass` of `parseWithErrorHandling` gets them the same way. `OpenidFederationError` takes `{ cause }` as its third argument instead of the cause itself.

### Patch Changes

- 233033d: The errors of `verifySchemaMeta`, `resolveSchemaReferences`, `assertValidSchemaMeta` and the `build()` of the builders list the errors of the document with `validationErrorMessage` of `@owf/identity-common`, so they escape control characters and list at most five errors at each level, each with its code. The `typ` of a SchemaMeta JWS, the `vct`, `extends` and `integrity` of a fetched document, and the `vct` of a catalogue entry are escaped and cut off with `errorMessageValue`. These values come from the JWS or the fetched documents, so they can no longer start a line of their own in a log, and the message no longer grows with the number of errors.
- 1e3c45b: `resolveSchemaReferences` verifies the `integrity` of a document over the bytes the `resolve` callback returned. For a `Uint8Array` that is a view into a larger buffer, such as a subarray or a Node.js `Buffer` of a short response, it hashed the whole underlying buffer, so a document with a correct `integrity` failed with `integrity mismatch`, and the hashed bytes were not the bytes that were parsed.
- Updated dependencies [a301134]
- Updated dependencies [1e3c45b]
- Updated dependencies [620dce6]
- Updated dependencies [1c36ed7]
- Updated dependencies [d31460d]
  - @owf/identity-common@0.12.0
  - @owf/crypto@0.12.0
  - @sd-jwt/sd-jwt-vc@0.25.2

## 0.8.0

### Patch Changes

- Updated dependencies [ee6339a]
  - @owf/identity-common@0.9.0
  - @sd-jwt/sd-jwt-vc@0.25.1
  - @owf/crypto@0.9.0

## 0.7.0

### Minor Changes

- 90614a9: Abbreviations and names in exports are written as words, e.g. `SdJwt` instead of `SDJwt` or `SDJWT`, and `Openid` instead of `OpenId`.
  
  **Breaking:** rename the exports as follows. The `name` of the renamed errors changes with them. Property names that the specifications define, such as `schemaURIs`, `LoTEType` and `X509SKIs`, don't change.
  
  - `@sd-jwt/core`: `SDJwt` to `SdJwt`, `SDJwtInstance` to `SdJwtInstance`, `SDJWTError` to `SdJwtError`, `SDJWTConfig` to `SdJwtConfig`, `SDJWTCompact` to `SdJwtCompact`, `KBJwt` to `KbJwt`, `KBOptions` to `KbOptions`, `FlattenJSON` to `FlattenJson`, `GeneralJSON` to `GeneralJson`, `DecodedSDJwt` to `DecodedSdJwt` and `getSDAlgAndPayload` to `getSdAlgAndPayload`. The types `kbHeader` and `kbPayload` are now `KbJwtHeader` and `KbJwtPayload`. The methods `toFlattenJSON`, `toGeneralJSON`, `SDJwt.decodeSDJwt`, `SDJwt.encodeSDJwt`, `KBJwt.verifyKB`, `KBJwt.fromKBEncode`, `Jwt.decodeJWT` and the static `DEFAULT_hashAlg` of `SDJwtInstance` and `SDJwtGeneralJSONInstance` are now `toFlattenJson`, `toGeneralJson`, `SdJwt.decodeSdJwt`, `SdJwt.encodeSdJwt`, `KbJwt.verifyKb`, `KbJwt.fromKbEncode`, `Jwt.decodeJwt` and `defaultHashAlg`.
  - `@sd-jwt/sd-jwt-vc`: `SDJwtVcInstance` to `SdJwtVcInstance`, `SDJWTVCConfig` to `SdJwtVcConfig`, `SDJWTVCStatusReference` to `SdJwtVcStatusReference` and `VCTFetcher` to `VctFetcher`.
  - `@owf/token-status-list`: `getListFromStatusListJWT` to `getListFromStatusListJwt`, `getStatusListFromJWT` to `getStatusListFromJwt`, `JWTClaimNames` to `JwtClaimNames`, `StatusListJWTPayload` to `StatusListJwtPayload`, `StatusListJWTHeaderParameters` to `StatusListJwtHeaderParameters` and `JWTwithStatusListPayload` to `JwtWithStatusListPayload`.
  - `@owf/eudi-lote`: `LoTE` to `Lote` in all exports, e.g. `validateLoTE` to `validateLote`, `createLoTE` to `createLote`, `LoTEError` to `LoteError` and `zLoTEDocument` to `zLoteDocument`. Also `JWKPublicKey` to `JwkPublicKey`, `LocalizedURI` to `LocalizedUri`, the builder method `addX509SKI` to `addX509Ski` and the profile option `requireNoPointersToOtherLoTE` to `requireNoPointersToOtherLote`. The list types are written the same way in the `LoteProfile` members and values, the `LOTE_TYPES` keys and the profile schemas, e.g. `LoteProfile.EUPIDProvidersList` to `LoteProfile.EuPidProvidersList`, `zEUPubEAAProvidersList` to `zEuPubEaaProvidersList` and `zMDLProvidersList` to `zMdlProvidersList`. The LoTEType URIs don't change.
  - `@owf/eudi-jades`: `JAdESError` to `JadesError`, `JAdESProfile` to `JadesProfile`, `CommitmentOIDs` to `CommitmentOids`, `OId` and `zOId` to `Oid` and `zOid`, `CompactJWS`, `FlattenedJWS` and `GeneralJWS` (and their `z` schemas) to `CompactJws`, `FlattenedJws` and `GeneralJws`, and the method `toFlattenedJSON` to `toFlattenedJson`.
  - `@owf/eudi-attestation-schema`: `SchemaURI` to `SchemaUri`, `SchemaURIMeta` to `SchemaUriMeta`, `SchemaURIBuilder` to `SchemaUriBuilder`, `schemaURI()` to `schemaUri()`, `zSchemaURI` to `zSchemaUri`, `AttestationLoS` to `AttestationLos`, `AttestationLoSValues` to `AttestationLosValues` and the builder method `addSchemaURI` to `addSchemaUri`.
  - `@owf/eudi-registration-certificate`: `isPSPSubEntitlement` to `isPspSubEntitlement`, `validateRegistrationCertificateJWTHeader` to `validateRegistrationCertificateJwtHeader`, and `JWT` and `CWT` to `Jwt` and `Cwt` in the header and payload types and schemas, e.g. `zRegistrationCertificateJWTHeader` to `zRegistrationCertificateJwtHeader`.
  - `@owf/eudi-tl`: `TSLType` to `TslType`.
  - `@openid4vc/utils`: `OpenId4VcBaseError` to `Openid4vcBaseError`, and `ContentType.OAuthAuthorizationRequestJwt` to `ContentType.OauthAuthorizationRequestJwt`.
  - `@openid4vc/openid4vp`: `parseOpenid4VpAuthorizationResponsePayload` to `parseOpenid4vpAuthorizationResponsePayload`, `ValidateOpenid4VpAuthorizationResponseResult` (and its `Dcql` and `Pex` variants) to `ValidateOpenid4vpAuthorizationResponseResult`, and the methods `Openid4vpVerifier.createOpenId4vpAuthorizationRequest` and `Openid4vpClient.resolveOpenId4vpAuthorizationRequest` to `createOpenid4vpAuthorizationRequest` and `resolveOpenid4vpAuthorizationRequest`.
  - `@owf/openid-federation`: `OpenId` to `Openid` in all exports, e.g. `OpenIdFederationError` to `OpenidFederationError`, `OpenIdProviderMetadata` to `OpenidProviderMetadata` and `openIdProviderEntityMetadata` to `openidProviderEntityMetadata`.
  - `@owf/cose`: `KeyOps.MACCreate` and `KeyOps.MACVerify` to `KeyOps.MacCreate` and `KeyOps.MacVerify`.
- 04cfd04: Error classes are named `FooError` and zod schemas `zFoo` in all packages.
  
  **Breaking:** `*Exception` is renamed to `*Error`, e.g. `IdentityException` to `IdentityError`, `SDJWTException` to `SdJwtError`, `JwtTimeClaimException` to `JwtTimeClaimError`, `X509Exception` to `X509Error` and `SLException` to `StatusListError`. The `name` of the errors changes with it. Zod schemas are renamed from `FooSchema` (or `fooSchema`) to `zFoo`, e.g. `TypeMetadataFormatSchema` to `zTypeMetadataFormat`, `SchemaMetaSchema` to `zSchemaMeta`, `issuerSignedItemSchema` to `zIssuerSignedItem` and `Iso4217CurrencyCode` to `zIso4217CurrencyCode`.

### Patch Changes

- db8c95f: - `decodeJades` and `verifyJades` of `@owf/eudi-jades` reject a `detachedPayload` for the ObjectIdByURIHash mechanism. That signature covers the `hashV` digests in `sigD`, not the objects (ETSI TS 119 182-1 clause 5.2.8.3), so the call resolved although the payload passed in was never verified. Compare the digest of each object of `sigD.pars` with `sigD.hashV` instead.
  - `verifySchemaMeta` of `@owf/eudi-attestation-schema` rejects a JWT whose `typ` is not `attestation-schema+jwt`, as `signSchemaMeta` sets it, so that another JWT signed with the same key is not taken for a SchemaMeta.
  - The README of `@owf/eudi-lote` says that a LoTE must be verified before its trusted entities are used, as the validators only check its content.
- Updated dependencies [90614a9]
- Updated dependencies [8db5da6]
- Updated dependencies [0f663bf]
- Updated dependencies [ebd0b4b]
- Updated dependencies [21cd668]
- Updated dependencies [ec2ed51]
- Updated dependencies [1a3bfbf]
- Updated dependencies [04ba15a]
- Updated dependencies [04ba15a]
- Updated dependencies [beec030]
- Updated dependencies [21cd668]
- Updated dependencies [a03af60]
- Updated dependencies [04ba15a]
- Updated dependencies [ec2ed51]
- Updated dependencies [cb487f1]
- Updated dependencies [5fff735]
- Updated dependencies [04cfd04]
  - @sd-jwt/sd-jwt-vc@0.25.0
  - @owf/crypto@0.8.0
  - @owf/identity-common@0.8.0

## 0.6.0

### Patch Changes

- Updated dependencies [23f227b]
  - @owf/identity-common@0.7.0
  - @owf/crypto@0.7.0
  - @sd-jwt/sd-jwt-vc@0.24.2

## 0.5.4

### Patch Changes

- Updated dependencies [13a53dc]
- Updated dependencies [eb3fef1]
- Updated dependencies [260114a]
- Updated dependencies [260114a]
  - @owf/crypto@0.6.2
  - @sd-jwt/sd-jwt-vc@0.24.1
  - @owf/identity-common@0.6.2

## 0.5.3

### Patch Changes

- Updated dependencies [bf9b7c8]
- Updated dependencies [0957fb1]
- Updated dependencies [1031dd7]
- Updated dependencies [70f7b34]
  - @owf/identity-common@0.6.1
  - @sd-jwt/sd-jwt-vc@0.24.0
  - @owf/crypto@0.6.1

## 0.5.2

### Patch Changes

- @owf/crypto@0.6.0
  - @owf/identity-common@0.6.0
  - @sd-jwt/sd-jwt-vc@0.23.2

## 0.5.1

### Patch Changes

- Updated dependencies [461f847]
  - @sd-jwt/sd-jwt-vc@0.23.1

## 0.5.0

### Minor Changes

- b4105be: Drop the CommonJS build from all packages; only ESM is now published. All environments targeted by this library support ESM natively. This removes the dual-package hazard that caused `instanceof` checks to fail in Metro/Hermes and similar single-module-system runtimes.

### Patch Changes

- Updated dependencies [b4105be]
- Updated dependencies [47e5ca8]
  - @owf/crypto@0.5.0
  - @owf/identity-common@0.5.0
  - @sd-jwt/sd-jwt-vc@0.23.0

## 0.4.2

### Patch Changes

- Updated dependencies [b020b40]
- Updated dependencies [1dd14dc]
- Updated dependencies [1cd910e]
- Updated dependencies [f599719]
- Updated dependencies [3b15c07]
  - @sd-jwt/sd-jwt-vc@0.22.0
  - @owf/crypto@0.4.2
  - @owf/identity-common@0.4.2

## 0.4.1

### Patch Changes

- 0a3916b: add x509 as a trust anchor
- Updated dependencies [a7b5b83]
  - @sd-jwt/sd-jwt-vc@0.21.1
  - @owf/crypto@0.4.1
  - @owf/identity-common@0.4.1

## 0.4.0

### Minor Changes

- 6e4a71b: Resolve `dc+sd-jwt` references as SD-JWT VC Type Metadata rather than as bare JSON Schema.
  
  `resolveSchemaReferences` now validates the resolved document against the new `TypeMetadataSchema`, cross-checks its `vct` against `meta.vct` from the catalogue entry, follows and merges the `extends` chain (verifying `extends#integrity` on each hop, with cycle detection and a `maxExtendsDepth` bound defaulting to 10), and resolves `schema_uri` as a second hop with `schema_uri#integrity` verified. The merged document is exposed as `ResolvedSchemaReference.typeMetadata`, and `parsedSchema` now holds the JSON Schema itself. References that are a plain JSON Schema remain supported.
  
  DCQL claims are taken verbatim from Type Metadata `claims[].path` when present, since Type Metadata already states every claim as a claims path pointer, and are inferred from the JSON Schema only as a fallback. The same claim set feeds `buildCredentialConfigurationTemplate`.
  
  Add an optional `issuanceProfile` to `SchemaMeta` describing the policy constraints a conformant issuer must satisfy, together with `buildCredentialConfigurationTemplate` and `validateIssuerMetadataAgainstProfile` for deriving and checking an OID4VCI `credential_configurations_supported` entry.
  
  **Breaking:** `verifyIntegrity` now defaults to `true`, and integrity is verified over the bytes as transferred. A `resolve` implementation must return the response body as a `string` or `Uint8Array`; returning already-parsed content throws unless `verifyIntegrity` is `false`. Previously the digest was computed over `JSON.stringify(content)` for parsed content, which does not match the transferred bytes.
  
  `version` is now validated as SemVer, the `x509Certificate` base64 pattern rejects lengths that are not a multiple of four, and the `integrity` pattern states that only `sha256` is supported.
- d055426: Align generated DCQL claims paths with the claims path pointer definition: a non-empty array of strings, `null`s and non-negative integers.
  
  Tuple-typed array schemas (a non-empty `prefixItems`, or the array form of `items`) now yield one claim per position addressed by its non-negative index, instead of a single path for the array field. A rest schema next to those positions (`items` alongside `prefixItems`, or `additionalItems`) is skipped, since a claims path pointer cannot address every index from a position onwards. The claims path types `DcqlClaim`, `DcqlClaimsPath` and `DcqlClaimsPathComponent` are exported.
  
  Fix claim extraction dropping a sub-schema that is shared between sibling properties by object identity, which can happen when a schema is resolved as an already-parsed object. Cycle detection is now scoped to the current branch instead of the whole traversal, so a shared sub-schema yields claims at every path it appears under.

### Patch Changes

- Updated dependencies [b7e7f15]
- Updated dependencies [5934a14]
- Updated dependencies [65a7173]
- Updated dependencies [65a7173]
- Updated dependencies [65a7173]
- Updated dependencies [65a7173]
  - @owf/identity-common@0.4.0
  - @sd-jwt/sd-jwt-vc@0.21.0
  - @owf/crypto@0.4.0

## 0.3.2

### Patch Changes

- 6aa8acc: update readme
- a7eb841: remove node api usage
  - @owf/crypto@0.3.2
  - @owf/identity-common@0.3.2

## 0.3.1

### Patch Changes

- @owf/crypto@0.3.1
- @owf/identity-common@0.3.1

## 0.3.0

### Patch Changes

- Updated dependencies [353df0c]
  - @owf/identity-common@0.3.0
  - @owf/crypto@0.3.0

## 0.2.0

### Minor Changes

- 6bd9c63: add package for attestation schema handling for rulebooks

### Patch Changes

- 81371c5: remove redundant format info
- b79d4ba: align package json for export
- 293e5ec: Also include commonjs builds
- Updated dependencies [b79d4ba]
- Updated dependencies [7ef6497]
- Updated dependencies [f50ec6e]
- Updated dependencies [293e5ec]
- Updated dependencies [6bd9c63]
  - @owf/identity-common@0.2.0
  - @owf/crypto@0.2.0

## 0.1.0

### Patch Changes

- Updated dependencies [7ef6497]
- Updated dependencies [f50ec6e]
  - @owf/identity-common@0.1.0
  - @owf/crypto@0.1.0
