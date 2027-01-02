# @owf/cose

## 0.13.0

### Minor Changes

- d553285: BREAKING: `CwtPayload.verifyClaims`, and so `Cwt.verify`, throws a `CoseError` with an issue per claim that doesn't verify, like `verifyJwtClaims` of `@owf/jose`. The codes are `claim_missing`, `claim_value_mismatch`, `expired` and `not_yet_valid`, and `path` is the claim key. `CwtClaimVerificationError` is removed.
- d553285: **Breaking:** `CoseValidationError`, the subclasses of `CoseError` and the CBOR errors are removed. Every error of `@owf/cose` is a `CoseError`, for COSE and CBOR alike, and the code of its issue says what failed. A `CoseError` no longer defaults its message to the name of its class.
  
  | Removed | Catch a `CoseError` with |
  | --- | --- |
  | `CoseValidationError` | the code of the header, payload or key that does not validate, e.g. `invalid_type`. It is no longer a `ValidationError` of `@owf/identity-common` |
  | `CborError` | any code, as `CoseError` is the error of CBOR too |
  | `CborDecodeError` | `invalid_format` with the `format` `cbor` |
  | `CborEncodeError` | `invalid_argument` |
  | `CoseInvalidSignatureError` | `invalid_signature` at `['signature']` or `['tag']` |
  | `CoseInvalidAlgorithmError` | `unsupported` at `['protectedHeaders', 1]` for an `alg` that is not a signature or MAC algorithm or has no JWA name. `invalid_argument` for an `algorithm` in the options or key that can't be used. `invalid_value` at `['key', 1]`, `['key', -1]` or `['key', 3]` for a key type, curve or AKP key `alg` the algorithm does not allow |
  | `CosePayloadMustBeDefinedError` | `invalid_argument` with the `argument` `detachedPayload` |
  | `CosePayloadInvalidStructureError` | `invalid_format` with the `format` `COSE_Sign1 or COSE_Mac0`, or `invalid_argument` for a CWT created with both a signature and a tag |
  | `CoseXNotDefinedError`, `CoseYNotDefinedError`, `CoseDNotDefinedError`, `CoseKNotDefinedError` | `missing_value` at the key parameter, e.g. `[-2]` for `x` |
  | `CoseInvalidValueForKtyError` | `missing_value` at `['kty']` of the JWK |
  | `CoseInvalidKtyForRawError`, `CoseKeyTypeNotSupportedForPrivateKeyExtractionError` | `unsupported` at `[1]`, the key type |
  | `CoseCertificateNotFoundError` | `key_not_found` |
  | `CoseX5ChainNotBoundError` | an issue at `['protectedHeaders', 34]`, the `x5t`: `missing_value` without one, `invalid_type` for one that is not a COSE_CertHash, `unsupported` for a hash algorithm other than SHA-256 and `invalid_value` for one that does not match the leaf |
  | `CwtDetachedPayloadError` | `unsupported` at `['payload']` |
  | `CwtPayloadDecodeError` | the issues of the payload below `payload`, e.g. `['payload', 2]`, or `invalid_format` at `['payload']` |
  | `CwtNotSignedError` | `missing_value` |
  | `CwtMissingVerifyContextError` | `invalid_argument` with the `argument` `ctx.sign1` or `ctx.mac0` |
  | `CoseUnsupportedMacError`, `CosePayloadMustBeNullError`, `CoseInvalidTypeForKeyError`, `CoseEphemeralMacKeyIsRequiredError` | were not thrown |
  
  A `detachedPayload` next to an embedded payload, a Sign1 or Mac0 encoded without its signature or tag, a `DataItem` without data or buffer and a `CborStructure` without an encoding schema throw a `CoseError` with `invalid_argument` instead of an `Error`. `cborDecode` lets the `CoseError` of a tagged structure it decodes through, so a tagged COSE_Sign1 that is not valid has the issues of its schema instead of `invalid_format`.
  
  `@owf/token-status-list`: `StatusListCwt.verify` throws a `StatusListError` with an `invalid_signature` issue for a signature or tag that does not verify, with the `CoseError` as `cause`.
  
  `@owf/mdoc`: the `mobileSecurityObject` of an `IssuerAuth` without payload throws `MdlParseError`.
  
  `@owf/eudi-registration-certificate`: `decodeRegistrationCertificateCwt` and `verifyRegistrationCertificate` no longer report every CWT that does not decode as `invalid_format` with the `format` `CWT`. They report the issues of the `CoseError`: `invalid_format` with the `format` `cbor` or `COSE_Sign1 or COSE_Mac0`, `unsupported` at `['payload']` for a detached payload, and the issues of a payload that does not validate below `payload`.
- 409fac7: A `CoseKey` is validated against the parameters of its key type (RFC 9052 Section 7.1), which are in `EcKeyParameter`, `OkpKeyParameter`, `OctKeyParameter` and `AkpKeyParameter`. For a key type without its own parameters, such as a text `kty`, only the common parameters are validated.
  
  **Breaking:** `CoseKeyParameter` only has the common parameters. Use `EcKeyParameter.Curve`, `X`, `Y` and `D` instead of `CoseKeyParameter.CurveOrK`, `X`, `Y` and `D`, and `OctKeyParameter.K` for the `k` of a symmetric key. A key with a curve of another key type (RFC 9053 Section 7.1), or with a parameter of another type, throws a `CoseValidationError`. So does an EC2 key with an `x` or `y`, or an OKP key with an `x` or `d`, that is not as long as its curve requires (RFC 9053 Section 7.1.1, RFC 8032 Section 5, RFC 7748 Section 6). `CoseKey.fromJwk` throws a `CoseValidationError` for an `x`, `y`, `d` or `k` that is not a base64url string or is empty, where it dropped the parameter, or threw an `IdentityCommonError` for a string that is not base64url. `curve`, `x`, `y` and `d` are `undefined` for a key type that does not have them.

### Patch Changes

- 409fac7: Support AKP keys with ML-DSA (RFC 9964) and brainpool EC2 keys.
  
  - `KeyType.Akp`, and `SignatureAlgorithm['ML-DSA-44']`, `['ML-DSA-65']` and `['ML-DSA-87']`, which `Sign1` only accepts with an AKP key of the same `alg`. `CoseKey` has the parameters `pub` and `priv`, and `CoseKey.fromJwk` and `CoseKey.jwk` convert them. An AKP key without a supported `alg`, or with a missing or invalid `pub` or `priv`, throws a `CoseValidationError`; before, `CoseKey.fromJwk` returned a key without its `pub`.
  - `Curve.BrainpoolP256r1`, `BrainpoolP320r1`, `BrainpoolP384r1` and `BrainpoolP512r1`, accepted with `ES256`, `ES384` and `ES512`, and `SignatureAlgorithm.ESB256`, `ESB320`, `ESB384` and `ESB512` (RFC 9864 Section 2.1), each only with its own curve. JOSE has no names for these curves, so `CoseKey.jwk` throws a `CoseError` for them.
  - `CoseKey.fromJwk` and `CoseKey.jwk` convert the curve `X448` (RFC 8037).
- 971993a: Logging a COSE or mdoc structure no longer prints its complete byte strings. `console.log` in Node.js and `JSON.stringify` show the fields of a `CborStructure`, such as `Sign1`, `CoseKey` or `IssuerSigned`, with a byte string as its length and first bytes: `Uint8Array(64) 41664cd7f055a945…`. The private key parameters `d`, `k` and `priv` of a `CoseKey` are shown as `[redacted]`. A `DataItem` and the byte strings of a `TypedMap` are shown as their length.
  
  The output of `JSON.stringify` is only for logging and can't be decoded again. Use `encode()` to store or send a structure.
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

- Updated dependencies [a301134]
- Updated dependencies [620dce6]
- Updated dependencies [1c36ed7]
- Updated dependencies [d31460d]
  - @owf/identity-common@0.12.0

## 0.9.0

### Minor Changes

- 1d58089: `Mac0` now puts an empty `external_aad` in the MAC_structure when none is passed, as RFC 9052 6.3 requires. It was left out, so tags didn't match other COSE implementations. The device MAC of `@owf/mdoc` now matches the example in ISO/IEC 18013-5 D.5.3.
  
  Tags created with an earlier version without `externalAad` still verify. When a tag doesn't match and no `externalAad` is passed, `Mac0.verifyAuthenticationCode` and `DeviceMac.verify` check it once more against the MAC_structure without `external_aad`.
  
  **Breaking:** earlier versions don't verify a tag created with this version without `externalAad`.
- 1d58089: `Mac0Context` has the same shape as `Sign1Context`. `authenticate` and `verify` get the `CoseKey` passed to the library, and `authenticate` always gets the `algorithm`. The library never reads the key material, so the key can stay in a key management system.
  
  **Breaking:** `Mac0.authenticate` and `Mac0Context` no longer accept a `Uint8Array` key. Pass a `CoseKey`, such as `CoseKey.create({ keyType: KeyType.Oct, k })` for a key held in software, or `CoseKey.create({ keyType: KeyType.Oct, keyId })` for a key in a key management system, and resolve it in the callback. An `algorithm` passed to `Mac0.authenticate` now takes precedence over the `alg` of the key.
  
  **Breaking:** the `CoseKey.privateKey` getter is removed, with `CoseDNotDefinedError`, `CoseKNotDefinedError` and `CoseKeyTypeNotSupportedForPrivateKeyExtractionError`. Read `CoseKey.d` or `CoseKey.k` instead.

### Patch Changes

- Updated dependencies [ee6339a]
  - @owf/identity-common@0.9.0

## 0.8.0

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
- f6d2c57: **Breaking:** `CwtClaimVerificationError` is a `ValidationError` with an issue per failing claim, such as `expired`, and no longer a `CoseError`.
- ec2ed51: `@owf/identity-common` exports `ValidationError`, which carries the validation `issues` of a value that does not validate, and `parseWithErrorHandling`, which parses with a zod schema and throws it. It also exports `zNumericDate`, `BaseSchema` and `zodErrorMap`, an error map to pass per parse. `parseWithSchema` without `codes` gives a custom issue that has no code `invalid_value` instead of throwing. With it, the messages of zod leave out their prefix, e.g. `Invalid input:`, as the code says it. An issue can have `pathLabels`, the path as a reader knows it, which the message of a validation error shows. The schema code `missing` is now `missing_value`, with the `expected` value as context. A union that no member matches has the issues of each member as `branches`, and a discriminated union the allowed discriminator values. A validation error message lists the members of such a union as numbered options, named by the labels of `unionParams(message, labels)`. New: `SchemaParseResult`. The output of `zTyp` is a `string`, so compare it with `isJwtTyp`.
  
  BREAKING: `@owf/cose` throws `CoseValidationError` instead of `ValidationError`. It extends the `ValidationError` of `@owf/identity-common`, whose `issues` replace `zodError`. Its issues have the CBOR keys as `path` and their names as `pathLabels`, and the unexpected keys of a map are one `unrecognized_keys` issue at the map, as zod reports them for an object. `@owf/cose` also no longer configures zod globally with `z.config` when it is imported, and no longer depends on `zod-validation-error`.
- 04cfd04: Error classes are named `FooError` and zod schemas `zFoo` in all packages.
  
  **Breaking:** `*Exception` is renamed to `*Error`, e.g. `IdentityException` to `IdentityError`, `SDJWTException` to `SdJwtError`, `JwtTimeClaimException` to `JwtTimeClaimError`, `X509Exception` to `X509Error` and `SLException` to `StatusListError`. The `name` of the errors changes with it. Zod schemas are renamed from `FooSchema` (or `fooSchema`) to `zFoo`, e.g. `TypeMetadataFormatSchema` to `zTypeMetadataFormat`, `SchemaMetaSchema` to `zSchemaMeta`, `issuerSignedItemSchema` to `zIssuerSignedItem` and `Iso4217CurrencyCode` to `zIso4217CurrencyCode`.

### Patch Changes

- 4e50fca: Reject a COSE `crit` header parameter that is an empty array. RFC 9052 Section 3.1 requires the array to have at least one value.
- ec2ed51: `CwtPayload.verifyClaims` rejects a token that does not carry a claim passed as `expectedIssuer`, `expectedSubject` or `expectedAudience`, where it used to skip the check.
- ec2ed51: `CoseError` and `CborError` extend `IdentityError` and are exported, so every COSE or CBOR error can be caught without listing the subclasses. Their `name`, `message` and `cause` are unchanged.
- 90614a9: `CoseKey.fromJwk` and `CoseKey.jwk` convert the JWK `key_ops` member (RFC 7517 Section 4.3). They used `keyOps` instead, so the key operations of a JWK were not converted, and the JWK of a COSE key had a `keyOps` member that JWK does not define. COSE `MAC create` and `MAC verify` (RFC 9052 Table 5) now become JWK `sign` and `verify` instead of `mACCreate` and `mACVerify`, and `sign` and `verify` of an `oct` JWK become `MAC create` and `MAC verify`.
- 3127af9: `IssuerAuth.verify` and `ReaderAuth.verify` check a protected `x5t`, if present. It must use SHA-256, as the second edition of ISO/IEC 18013-5 (12.3.4 and 12.5.4) requires, and match the issuer or reader certificate. The new checks are `The x5t in the protected header, if present, must be SHA-256 and match the issuer certificate` and the same for the reader certificate. An IssuerAuth or ReaderAuth without an `x5t` still verifies.
  
  `ReaderAuth.verify` and `Holder.verifyDeviceRequest` now need `crypto` in their context.
  
  `Issuer.sign`, `IssuerSignedBuilder.sign` and the `readerAuth` option of `IsoMdocDcApi.createRequest` accept `includeX5t`. It adds a SHA-256 `x5t` of the leaf certificate to the protected header, as the second edition recommends. It's off by default, because the first edition has only `alg` in the protected header.
  
  `@owf/cose` exports `verifyX5t`, which checks the protected `x5t` of a COSE structure against a certificate, and a `HashAlgorithm` enum with the COSE value of SHA-256.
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

### Minor Changes

- 747a242: Support the fully-specified COSE signature algorithms of RFC 9864: `SignatureAlgorithm.ESP256` (-9), `ESP384` (-51) and `ESP512` (-52) from § 2.1, and `Ed25519` (-19) and `Ed448` (-53) from § 2.2. `Sign1.algorithm` accepts them. `coseKeyToJwkClaim.algorithm` and `Sign1.jwaAlgorithm` convert ESP256, ESP384 and ESP512 to the JWA `ES256`, `ES384` and `ES512`, and Ed25519 and Ed448 to the JWA names of the same name. `jwkToCoseKey.alg('ES256')` still returns `ES256` (-7), and `jwkToCoseKey.alg('Ed25519')` returns -19.
  
  `Sign1.sign` and `Sign1.verifySignature` throw `CoseInvalidAlgorithmError` when the key type or curve of the key does not match the algorithm (RFC 9053 § 2.1 and § 2.2, RFC 9864 § 2.1 and § 2.2). ES256, ES384 and ES512 require an EC2 key on P-256, P-384 or P-521, and EdDSA an OKP key on Ed25519 or Ed448. The fully-specified algorithms require the one curve they are defined for. The `alg` of the key is not compared, and RSA algorithms are not checked.
  
  In `@owf/mdoc`, issuer auth, device auth, reader auth, `verifyStatusListToken` and `verifyIdentifierListToken` accept these algorithms. Device auth now verifies through `Sign1.verifySignature`, so the `sign1.verify` callback receives the `alg` of the device signature, and the key check applies to it.

### Patch Changes

- 057107b: Use the registered JWK `crv` names `P-384` and `P-521`. `fromJwk` now accepts these values, and `.jwk` emits them instead of `p-384` and `p-521`.
- 01b6985: import `cbor-x` through its pure JS `encode`/`decode` entry points, so bundling for Cloudflare Workers and other edge runtimes no longer pulls in the native `cbor-extract` loader and `child_process`. This also fixes `@owf/token-status-list` and `@owf/mdoc` in those runtimes.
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

### Patch Changes

- b7002dd: Add `getIntegrityProtectedX5Chain`, which reads the `x5chain` of a COSE structure from the protected header, or else from the unprotected header when a protected `x5t` (SHA-256) matches its leaf, as RFC 9360 requires. An unbound unprotected `x5chain` throws `CoseX5ChainNotBoundError`.
- dacb544: Reject a token at its `exp` instant. `verifyStatusListJwtClaims` (and so `verifyStatus`) and `CwtPayload.verifyClaims` (and so `Cwt.verify` and `StatusListCwtPayload.verifyClaims`) accepted a token when the current time was exactly `exp` plus the skew. RFC 7519 section 4.1.4 says a token MUST NOT be accepted on or after its `exp`, and RFC 8392 gives `exp` the same meaning in a CWT. This matches `@sd-jwt/core`.
- Updated dependencies [b4105be]
  - @owf/identity-common@0.5.0

## 0.4.2

### Patch Changes

- @owf/identity-common@0.4.2

## 0.4.1

### Patch Changes

- @owf/identity-common@0.4.1

## 0.4.0

### Minor Changes

- 46a42a3: Verify a CWT from the CWT itself.
  
  `CwtPayload.verifyClaims` checks the claims set: that the claims the CWT type requires are present, that `iss` / `sub` / `aud` are the expected ones, and that the token is within its validity window (compared against `now` with a `skewSeconds` of 30 seconds by default). Nothing is required unless `requiredClaims` says so (or an extended `CwtPayload` class defines it as required).
  
  A CWT type overrides/extends `verifyClaims` to apply its own rules, and the options it takes travel with it: `Cwt.verifyClaims` and `Cwt.verify` forward the payload class's own option type, so a CWT type that requires more than the registered claims requires it on the `Cwt` methods too.
  
  `Cwt.verify` verifies a token completely (signature/tag and claims + subclass verifications):
  
  ```ts
  await cwt.verify({ key, expectedSubject: 'https://example.com/statuslists/1' }, { sign1: sign1Context })
  ```
  
  The verify method supports both `Sign1` and `Mac0` verification, so the `ctx` takes a callback for each (both optional) To make that distinction available, `Cwt` now holds `signature` and `tag` separately instead of one merged `signatureOrTag` field. `signatureOrTag` remains as a read-only getter over the two, and a CWT constructed with both is rejected.
- 46a42a3: Supply `externalAad` at the call that uses it, rather than holding it on the structure. It is now a parameter of every sign and verify call that may use it. This fixes an issue where the property was not correctly used when provided.
  
  ```ts
  const token = await cwt.signAndEncode({ signingKey, algorithm, externalAad }, sign1Context)
  await Cwt.fromToken(token, { payload: CwtPayload }).verify({ key, externalAad }, { sign1: sign1Context })
  ```
  
  Breaking: `externalAad` is removed from `Sign1Options`, `Mac0Options` and `CwtOptions`, and from the `Sign1.externalAad` / `Mac0.externalAad` / `Cwt.externalAad` properties. Pass it to the call instead.
- 46a42a3: Typed CWT payload and headers, extensible per CWT type.
  
  A CWT type is expressed by the structures it is made of, each validating itself through its own `encodingSchema`. `Cwt` holds no schemas and no per-type statics.
  
  - Payload: a `CwtPayload` subclass, schema from `extendCwtPayloadClaims`. The registered RFC 8392 claims are typed accessors (`issuer`, `subject`, `audience`, `expirationTime`, `notBefore`, `issuedAt`, `cwtId`); `getClaim` reads any claim, `unknown` if undeclared. A claim redeclared as required is no longer optional on the inherited accessor.
  - Headers: a `ProtectedHeaders` / `UnprotectedHeaders` subclass, schema from `extendCoseHeaderClaims` (wrapped in `protectedHeadersSchema` for the protected bucket, which is carried in a bstr). Each bucket validates only against its own schema, so a parameter that must be integrity protected cannot be satisfied by an unprotected copy.
  - Decoding names the classes, and types the result from them:
  
  ```ts
  const cwt = Cwt.fromToken(token, {
    payload: StatusListCwtPayload,
    protectedHeaders: StatusListCwtProtectedHeaders,
  })
  ```
  
  A CWT type that carries extra logic subclasses `Cwt` and overrides `fromToken` to supply them, so callers do not repeat the classes.
  
  `typ` (16, RFC 9596) is now `RegisteredCwtHeaderClaimKey.Typ`, readable as `Cwt.typ`. `typ` and `algorithm` read the protected headers only; `keyId` falls back to unprotected.
  
  Breaking changes:
  
  - `CwtOptions` is no longer `Sign1Options | Mac0Options`. `Cwt` takes a `CwtPayload` as `payload` plus `signatureOrTag`; the signed bytes are `payloadBytes`.
  - `Cwt.payload` is a `CwtPayload`, not `Uint8Array | null`. A detached payload throws `CwtDetachedPayloadError` at `fromToken`, an invalid claims set `CwtPayloadDecodeError`.
  - `Cwt.fromToken` requires the structures as a second argument, e.g. `Cwt.fromToken(token, { payload: CwtPayload })`.
  - `ProtectedHeaders` / `UnprotectedHeaders` are typed by their header map, so `decodedStructure` reflects the profile's map.
  - `StatusListCwtPayload.getCustomClaim` is replaced by `getClaim`, which infers the value type instead of taking it as a type argument.
  - `StatusListCwtHeaderKey` is removed; use `RegisteredCwtHeaderClaimKey.Typ`.
  - `StatusListCwt` requires protected `typ` = `application/statuslist+cwt`, via the new `StatusListCwtProtectedHeaders`. Still defaulted when absent, but a token with a different `typ` is now rejected.

### Patch Changes

- 46a42a3: Keep the protected header bytes a COSE structure was decoded from, so a token verifies against what its issuer actually signed.
  
  RFC 9052 puts the protected headers into the `Sig_structure` / `MAC_structure` as an opaque bstr, so what is signed is the exact bytes the issuer sent. `ProtectedHeaders` only kept the decoded header map and re-encoded it on every use, which is not byte-preserving for input that is valid CBOR but not the form we would write — a non-shortest-form integer, an indefinite-length map, a float, a bignum, a tag 0 date. The signature over such a token then failed to verify, reported as an invalid signature with nothing to point at the real cause.
  
  `ProtectedHeaders` now retains the bstr it was decoded from and returns it from `encodedStructure`, the same way `Cwt` already retained the payload bytes. `Sign1`, `Mac0` and `Cwt` pick this up without changes, including through the re-decode into a CWT type's own header class.
  
  The retained bytes are dropped as soon as the header map is changed, so headers that are modified before signing encode from the map as before. A change the map cannot see — a header *value* mutated in place, e.g. `headers.get(x5chain)[0] = ...` — has to be reported with the new `ProtectedHeaders.markModified()`, which is the `Cwt.markPayloadModified()` of the header side.
  
  `CwtStructureClass` (the structural type `Cwt.fromToken` takes its structures as) now describes `fromEncodedStructure` as returning the structure instance rather than something to re-wrap, since re-wrapping an instance around its decoded structure drops state like these bytes. Every `CborStructure` subclass already satisfies it.
- 8c4c570: Add a `keyLabels` option to `typedMap`, so validation errors can name a numeric CBOR label instead of only showing the number: `Expected key 'ExpirationTime (4)' to be defined.` A numeric TypeScript enum can be passed directly, and several can be merged with a spread.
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

### Minor Changes

- 4bd7eb7: fix: correctly handle detached payload vs payload on sign1 and mac0. The detached payload is not available on the Sign1 and Mac0 classes anymore, and should be provided to the method classes directly. Detached payload cannot be provided anymore when embedded payload is already present. The `mac0` and `sign1` structures are not passed anymore to the context, but the already encoded data is provided.
- dad635c: refactor: only allow CoseKey as return value for getPublicKey in x509 context
- 6309c48: Reworked the handling of algorithm name extraction:

  - `alg` is only extracted from protected headers for Mac0 and Sign1
  - No error is thrown when the alg cannot be extracted, since it's not a required parameter according to the COSE spec
  - `algorithmName` on the Mac0 and Sign1 classes have been replaced by `algorithm` (COSE Algorithm identifier, number) and `jwaAlgorithm` (JOSE Algorithm identifier, string)
  - `algorithm` is now provided to the verification methods in Sign1 and Mac0 context as optional parameter
  - The `alg` parameter in `x509.getPublicKey` context method has been renamed to `algorithm` is now a COSE algorithm identifier, and optional due to `alg` not being required in Mac0 and Sign1 anymore.

- dad635c: refactor: only allow CosKey for sign1.verify
- 353df0c: fix: do now allow array of certificates in x509 context
- 353df0c: refactor: rename Mac0Context 'mac' method to 'authenticate'
- 2b0eeaf: Type the known COSE header claims. `kid` (label 4) is now validated as a bstr when decoding protected and unprotected headers, so a malformed `{ 4: undefined }` is rejected for every `Sign1`-derived structure (e.g. a `deviceSignature`) instead of being silently accepted. The other registered labels are enumerated as known keys; additional/private-use labels still pass through. `ProtectedHeaders`/`UnprotectedHeaders` now back their structure with a `TypedMap`, and the `.headers` accessor keeps `kid` typed as a bstr while allowing access to any other integer label.

### Patch Changes

- f1f42db: - cosekey algorithm now also can be MacAlgorithm
  - Some support for ed25519 to get the public and private key
- 353df0c: feat: add status list info objects for referenced status list token
- Updated dependencies [353df0c]
  - @owf/identity-common@0.3.0

## 0.2.0

### Patch Changes

- b79d4ba: align package json for export
- Updated dependencies [b79d4ba]
- Updated dependencies [7ef6497]
- Updated dependencies [f50ec6e]
- Updated dependencies [293e5ec]
  - @owf/identity-common@0.2.0
