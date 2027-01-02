# @sd-jwt/sd-jwt-vc

## 0.26.0

### Minor Changes

- f9ae252: **Breaking:** SD-JWTs are signed and verified through `@owf/jose`. The `signer`, `verifier`, `kbSigner`, `kbVerifier` and `statusVerifier` options are replaced by the `SignJwsCallback` and `VerifyJwsCallback` options `signJws` and `verifyJws`, with `keyBinding.signJws`, `keyBinding.verifyJws` and `status.verifyJws` to use other callbacks for the key binding JWT and the Status List Token. The callbacks sign or verify the signing input and report the public key they used, so a string signer and verifier can be wrapped:
  
  ```ts
  const signJws: SignJwsCallback = async (_signer, { signingInput }) => ({ signature: await signer(signingInput), signerJwk: publicJwk })
  const verifyJws: VerifyJwsCallback = async (_signer, { signingInput, signature }) =>
    (await verifier(signingInput, signature)) ? { verified: true, signerJwk: publicJwk } : { verified: false }
  ```
  
  **Breaking:** `SdJwtGeneralJsonInstance.issue` takes `{ signatures: [{ signer, header? }] }` with a `JwsSigner`, instead of `sigs` with a signer function, `alg` and `kid`. Like `SdJwtInstance.issue`, it rejects claims and headers that `verify` would reject, such as a selectively disclosable `exp` that is not a number. `issue` takes an optional `signer` too (`SdJwtIssueOptions`), whose `kid`, `jwk`, `x5c` or `trust_chain` is added to the header, and `present` takes one as `kb.signer`; both default to a `custom` signer with `signAlg` or `keyBinding.signAlg`. `verify` returns the verified `signer`.
  
  **Breaking:** `Jwt`, `KbJwt`, `SdJwt`, `SdJwtInstance` and `SdJwtVcInstance` are generic over zod schemas instead of types. The JWT classes and `decodeJwt` take a `headerSchema` and `payloadSchema`, and the instances a `headerSchema` and `decodedPayloadSchema`, with which they validate and type what they issue and verify. `zSdJwtHeader`, `zSdJwtPayload`, `zSdJwtDecodedPayload`, `zKbJwtHeader`, `zKbJwtPayload`, `zSdJwtVcHeader`, `zSdJwtVcPayload` and `zSdJwtVcDecodedPayload` are exported to compose them from.
  
  **Breaking:** decoding and verifying a JWT raises the `JoseError` of `@owf/jose` instead of an `SdJwtError`, with a code such as `invalid_format` or `invalid_signature`, and `SdJwtError` extends `IdentityError` of `@owf/identity-common`. A claim that does not verify, such as an `expectedIssuer` or `expectedVct` that does not match, throws a `JoseError` with a `claim_missing` or `claim_value_mismatch` issue. `JwtTimeClaimError` extends `JoseError` instead of `SdJwtError`, with the same `code` and `details` and the issues of the claims. `safeVerify` classifies a `JoseError`, which has no `code`, by the code and path of its first issue.
  
  **Breaking:** the `Signer`, `SignerSync`, `Verifier`, `VerifierSync`, `KbVerifier` and `JwtPayload` types, `validateJwtPayload` (use `verifyJwtClaims` of `@owf/jose`) and the `skipJwtClaimValidation` option are removed, and `VerifierOptions` no longer accepts arbitrary options. `Jwt.sign`, `Jwt.verify`, `KbJwt.verifyKb` and `GeneralJson.addSignature` take the `@owf/jose` callbacks in an options object. `KbJwt.verifyKb` takes the `cnf` claim of the SD-JWT instead of its `payload`. `Jwt.verify` takes the options of `verifyJwt` of `@owf/jose`, such as `now` instead of `currentDate`, with its 30 second default clock skew, and the `Jwt` constructor no longer takes `signature` or `encoded`.
  
  **Breaking:** `present`, `getPresentDisclosures`, `keys`, `presentableKeys` and `getClaims` of `SdJwt` take an options object `{ hasher, allowedHashAlgorithms? }` (`SdJwtHashOptions`) instead of the `hasher`, and `SdJwt.fromEncode`, `SdJwt.decodeSdJwt` and the functions `decodeSdJwt`, `decodeSdJwtSync`, `getClaims`, `getClaimsSync`, `present`, `presentSync`, `presentableKeys`, `presentableKeysSync`, `unpack` and `unpackSync` take the `hasher` in their options (`SdJwtHashSyncOptions` for the sync ones): `sdjwt.present(frame, hasher)` → `sdjwt.present(frame, { hasher })`, `SdJwt.fromEncode(encoded, hasher)` → `SdJwt.fromEncode(encoded, { hasher })`, `decodeSdJwt(encoded, hasher)` → `decodeSdJwt(encoded, { hasher })`, `getClaims(payload, disclosures, hasher)` → `getClaims(payload, disclosures, { hasher })` and `present(encoded, frame, hasher)` → `present(encoded, frame, { hasher })`. `getSdAlgAndPayload` takes the allowed algorithms as `{ allowedHashAlgorithms }`.
  
  **Breaking:** the options of the key binding JWT and the Status List Token are grouped in `keyBinding` and `status`:
  
  - `kbSignAlg` → `keyBinding.signAlg`
  - `keyBindingNonce` → `keyBinding.nonce`, `expectedKeyBindingAudience` → `keyBinding.expectedAudience`, `keyBindingMaxAgeSeconds` → `keyBinding.maxAgeSeconds` and `allowedKeyBindingAlgorithms` → `keyBinding.allowedAlgorithms` of `verify` and `safeVerify`
  - `statusListFetcher` → `status.fetchStatusList`, `statusValidator` → `status.checkStatusValue` (`StatusValidator` → `StatusValueChecker`, `StatusValidatorContext` → `StatusValueCheckContext`) and `maxStatusListDecompressedBytes` → `status.maxDecompressedBytes` of `SdJwtVcConfig`
  - `disableStatusVerification` of `verify` → `status.disableValidation` of `SdJwtVcInstance.verify`
  
  **Breaking:** `SdJwtVcInstance` and `SdJwtVcConfig` no longer take a type parameter for custom verification options, as `status.verifyJws` does not get the verification options: pass the key of the status list issuer to `verify` as `status: { signer }` instead.
  
  Verification is stricter:
  
  - `alg: none` in any casing and symmetric algorithms (unless `allowSymmetricAlgorithms` is set) are rejected. A `crit` header parameter is rejected with a `JoseError` with an `unsupported_crit` issue, unless it is listed in the new `understoodCriticalParameters` option.
  - The key binding JWT must be signed with the key the `cnf` claim names by `jwk`, `jkt` or `kid`, so key binding fails for an SD-JWT without such a `cnf`.
  - A key binding JWT without `iat`, `aud`, `nonce` or `sd_hash`, or with an empty one, can no longer be decoded. An empty `_sd_alg` or digest in `_sd` is rejected too.
  - A DID signer of the issuer-signed JWT must match `iss`, also when `iss` is selectively disclosed, and the issuer-signed JWT must not have `typ` `kb+jwt`.
  - `allowedDisclosureHashAlgorithms` also applies when verifying, and `safeVerify` rejects reserved claim names like `verify` does.
  
  `safeVerify` classifies an error thrown by a verification callback by the code the callback set, or as `UNKNOWN_ERROR`, for the issuer-signed JWT and the Key Binding JWT alike. It no longer reads the issues of a token the callback verified itself. A Key Binding JWT that doesn't decode has its issues under `kbJwt`, with the code `KEY_BINDING_SIGNATURE_INVALID`. A disclosure that isn't referenced gives `INVALID_SD_JWT`.
- 469f4d5: **Breaking:** a Status List Token that doesn't verify is rejected with the `StatusListError` of `@owf/token-status-list` itself, so it keeps its issues, e.g. `expired` for an expired Status List Token, instead of a `StatusListError` with `details` `{ uri }` and, for a failed time check, a `JwtTimeClaimError` with `JWT_EXPIRED` as `cause`. `StatusListVerificationErrorDetails` is removed, as no error has these `details` anymore.
- f9ae252: **Breaking:** The signer of the Status List Token of a credential is established from its header before `status.verifyJws` is called, so a header that identifies the signer in more than one way, or a DID `kid` that is not the `iss`, is rejected. The new `signer`, `allowedSignerMethods`, `allowMultipleSignerMethods` and `allowedAlgorithms` of the `status` options, of the instance or of `verify` and `safeVerify`, narrow the accepted signers and algorithms, for example `{ allowedSignerMethods: ['x5c'] }` to reject a token signed with a key in its own `jwk` header. To verify every token with a key of your own, as `statusVerifier` did, pass `signer: { method: 'custom', alg, kid }`, which ignores the header. `allowedSignerMethods: ['custom']` still rejects a header with an `x5c`, `jwk`, `trust_chain` or DID `kid`.
- f9ae252: **Breaking:** SD-JWT VCs are verified more strictly:
  
  - A header without the `typ` `dc+sd-jwt` fails decoding with a `JoseError` with an `invalid_typ` issue (`INVALID_JWT_FORMAT` in `safeVerify`) instead of an `SdJwtError` with `INVALID_SD_JWT`.
  - `getVct` decodes the SD-JWT VC with its disclosures before it verifies the signature, so it needs the `hasher` too.
  - `vct` must be a non-empty string in the clear, and `vct#integrity` must not be empty. A credential in which `vct` was selectively disclosed fails decoding with a `JoseError` (`INVALID_JWT_FORMAT` in `safeVerify`) instead of an `SdJwtError` with `INVALID_SD_JWT`.
  
  The `vct#integrity` and `extends#integrity` checks call the hasher with the IANA name of the hash algorithm, such as `sha-256`, as the disclosures do. They compare the base64 decoded digest, so a value without padding or in base64url is accepted too (SD-JWT VC draft 28 Section 6), and a digest that does not match raises an `SdJwtError` instead of a plain `Error`.
  
  **Breaking:** `SdJwtVcStatusReference` is the `status` claim as `zSdJwtVcDecodedPayload` validates it: `status_list` is optional, as the claim can use another mechanism (SD-JWT VC draft 28 Section 2.2.2.3).

### Patch Changes

- 2db1169: The new `SdJwtVcInstance.resolveTypeMetadata` resolves the type metadata of a `vct` (and optionally with its `vct#integrity)` and `extends` chain, as `getVct` does after it verified the SD-JWT VC. Callers that have only a `vct`, such as a verifier resolving the chain of a requested `vct`, can resolve its type metadata again. It fetches the `vct`, so pass only a `vct` from a source you trust. For the `vct` of an SD-JWT VC, use `getVct`.
- Updated dependencies [d553285]
- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
- Updated dependencies [10c48e8]
- Updated dependencies [447afa3]
- Updated dependencies [f9ae252]
- Updated dependencies [962d500]
- Updated dependencies [303bed4]
- Updated dependencies [95a769e]
- Updated dependencies [95a769e]
- Updated dependencies [f9ae252]
- Updated dependencies [469f4d5]
- Updated dependencies [469f4d5]
  - @owf/token-status-list@0.13.0
  - @owf/identity-common@0.13.0
  - @owf/jose@0.13.0
  - @sd-jwt/core@0.26.0

## 0.25.2

### Patch Changes

- 1c36ed7: A failed fetch of an external resource is reported with the new validation code `fetch_failed`. Its context has the `type` of resource, the `url` and the `failure` (`request`, `status`, `too_large` or `content_type`). Its message includes the reason, e.g. `fetch failed (getaddrinfo ENOTFOUND example.org)`, but not the `url`.
  
  - `fetchStatusList` and `IdentifierListCwt.fetch` throw an error with this issue, and a failed mdoc status check has it in its `issues`.
  - SD-JWT VC verification reports it as `STATUS_LIST_FETCH_FAILED` instead of `STATUS_VERIFICATION_FAILED`.
  - `errorMessageWithCause` gives the message of an error with that of its `cause`.
  - `isFetchFailedRequestError` tells whether an error of `fetchWithLimits` or `fetchAndParse` is for a request that failed, e.g. on DNS or the connection, rather than for the response it got.
  
  **Breaking:** `fetchWithLimits`, `fetchAndParse` and the `@openid4vc/utils` fetchers throw an `IdentityCommonError` with the `fetch` error as `cause`, instead of that error or a `FetchError`. `fetchStatusList` throws a `StatusListValidationError` instead of a `StatusListError`. The registration certificate code `status_list_unavailable` is now `fetch_failed`. Check for it with `findIssue('fetch_failed')`.
- Updated dependencies [a301134]
- Updated dependencies [620dce6]
- Updated dependencies [1c36ed7]
- Updated dependencies [d9aa2eb]
- Updated dependencies [d31460d]
  - @owf/identity-common@0.12.0
  - @owf/token-status-list@0.12.0
  - @sd-jwt/core@0.25.2

## 0.25.1

### Patch Changes

- Updated dependencies [1d58089]
- Updated dependencies [ee6339a]
- Updated dependencies [765a3b6]
  - @owf/token-status-list@0.9.0
  - @owf/identity-common@0.9.0
  - @sd-jwt/core@0.25.1

## 0.25.0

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
- 21cd668: The new `maxStatusListDecompressedBytes` of `SdJwtVcConfig` limits the size the status list of a credential may inflate to, 16 MiB by default. `verify` and `safeVerify` reject a larger list, and read the status in the decompressed bytes of the list, so it takes no more memory than its decompressed size.
  
  The default `statusListFetcher` fetches the status list with `fetchStatusList` of `@owf/token-status-list`, and rejects a response larger than 16 MiB, or the `statusList` limit of the new `fetchLimits` of `SdJwtVcConfig` (see `FetchLimits` of `@owf/identity-common`). Before, it read a response of any size. Its timeout of 10 seconds now covers reading the body, and its errors are a `StatusListError` with the message of `fetchStatusList`, such as `Could not fetch status list, response status '500'` instead of `Error fetching status list: 500`.
  
  The default `vctFetcher` rejects a type metadata response larger than 1 MiB, or the `typeMetadata` limit of `fetchLimits`. Before, it read a response of any size.
  
  Both default fetchers fetch with the new `fetch` of `SdJwtVcConfig`, the global `fetch` by default, which gets `{ type: 'statusList' }` or `{ type: 'typeMetadata' }`, the new `SdJwtVcFetchType`, as its third argument.
- a03af60: The context of the `statusValidator` has `statusListJwt`: the `compact` status list token with its decoded `header` and `payload`, after its signature and claims are verified. Use it to cache the token, for example until its `exp` or for its `ttl`, without decoding it again.
- 04cfd04: Error classes are named `FooError` and zod schemas `zFoo` in all packages.
  
  **Breaking:** `*Exception` is renamed to `*Error`, e.g. `IdentityException` to `IdentityError`, `SDJWTException` to `SdJwtError`, `JwtTimeClaimException` to `JwtTimeClaimError`, `X509Exception` to `X509Error` and `SLException` to `StatusListError`. The `name` of the errors changes with it. Zod schemas are renamed from `FooSchema` (or `fooSchema`) to `zFoo`, e.g. `TypeMetadataFormatSchema` to `zTypeMetadataFormat`, `SchemaMetaSchema` to `zSchemaMeta`, `issuerSignedItemSchema` to `zIssuerSignedItem` and `Iso4217CurrencyCode` to `zIso4217CurrencyCode`.

### Patch Changes

- 1a3bfbf: `aka_vcts` is now a protected claim, as SD-JWT VC draft 23, Section 2.2.2.3 requires. `issue` rejects a disclosure frame for `aka_vcts` or one of its elements, and verification rejects an SD-JWT VC in which `aka_vcts` arrived in a Disclosure or has selectively disclosable elements.
- 04ba15a: `SdJwtVcInstance.getVct`, and `verifyTypeMetadata` without type metadata, verify the signature of the SD-JWT VC before they fetch its `vct` (RFC 9901 Section 7.1). Before, they fetched the `vct` and its `extends` chain from an SD-JWT VC with any signature, which let anyone make the verifier send requests to a URL of their choice. Both now need the `verifier`, and take the verification options as a new last parameter. Claims such as `exp` are still not checked.
- 04ba15a: The default status list and type metadata fetchers of `SdJwtVcInstance` no longer put the body of a fetched response into their errors, and type metadata that is not valid JSON no longer gives a `SyntaxError` that quotes the body. `verify` and `safeVerify` pass these errors on, so they could return the response of an internal endpoint to whoever presented the credential, for example when a verifier accepts credentials of issuers it does not know.
- beec030: `SdJwtVcInstance.safeVerify` fetches the status list and the type metadata only when the SD-JWT VC was verified. It used to fetch the `status_list.uri` and `vct` of a credential with an invalid signature too, which let anyone make the verifier send requests to a URL of their choice. Such a credential is no longer reported with `STATUS_*` or `VCT_*` errors, only with the errors of its verification.
- 04ba15a: `SdJwtVcInstance.verify`, `safeVerify`, `validate` and `getVct` reject a JWT whose `typ` header is not `dc+sd-jwt` (SD-JWT VC draft 23, Section 2.2.1), with the code `INVALID_SD_JWT`. Before, they accepted any JWT signed with a key the verifier trusts as an SD-JWT VC, such as the Status List Token of the issuer. Credentials without `typ`, as issued with `omitTyp`, or with the `vc+sd-jwt` of earlier drafts are rejected too. `application/dc+sd-jwt` is accepted (RFC 7515 Section 4.1.9). `SdJwtVcInstance.issue` now refuses the `omitTyp` option, because the issuer MUST include `typ`.
- Updated dependencies [90614a9]
- Updated dependencies [0f663bf]
- Updated dependencies [ebd0b4b]
- Updated dependencies [21cd668]
- Updated dependencies [ec2ed51]
- Updated dependencies [ec2ed51]
- Updated dependencies [946d9af]
- Updated dependencies [21cd668]
- Updated dependencies [21cd668]
- Updated dependencies [5441d63]
- Updated dependencies [21cd668]
- Updated dependencies [cb487f1]
- Updated dependencies [5fff735]
- Updated dependencies [04cfd04]
  - @owf/token-status-list@0.8.0
  - @sd-jwt/core@0.25.0
  - @owf/identity-common@0.8.0

## 0.24.2

### Patch Changes

- Updated dependencies [23f227b]
  - @owf/identity-common@0.7.0
  - @owf/token-status-list@0.7.0
  - @sd-jwt/core@0.24.2

## 0.24.1

### Patch Changes

- eb3fef1: `svg_templates` in the type metadata rendering is now optional in the `TypeMetadataFormat` type. Parsing type metadata without `svg_templates` or `svg_template` no longer adds an `svg_templates: undefined` key.
- 260114a: Sub-claims of a protected claim can no longer be selectively disclosed, as SD-JWT VC requires. `issue` rejects a disclosure frame for any sub-claim of `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity` or `status` (for example the `status_list` of `status`), and verification rejects an SD-JWT VC whose issuer-signed protected claims have a selectively disclosable sub-claim, whether the holder reveals it or not.
- 260114a: Verification now rejects an issuer-signed JWT or Key Binding JWT whose header has `crit`, as RFC 7515 requires for extensions the verifier does not understand, and an SD-JWT VC in which a protected claim (`iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity` or `status`) arrived in a Disclosure.
- Updated dependencies [260114a]
- Updated dependencies [13a53dc]
  - @sd-jwt/core@0.24.1
  - @owf/token-status-list@0.6.2
  - @owf/identity-common@0.6.2

## 0.24.0

### Minor Changes

- 1031dd7: Add `verifyTypeMetadata` to check the claims of an SD-JWT VC against its type metadata: extra claims, missing or undisclosed mandatory claims, and `sd` violations. `verify` and `safeVerify` add the result as `typeMetadataVerification` when `loadTypeMetadataFormat` is enabled.

### Patch Changes

- 0957fb1: Fix the mandatory claim checks of `verifyTypeMetadata`: claim names such as `constructor` are no longer found on `Object.prototype`, a mandatory claim under a `null` path is undisclosed when every element is withheld and missing when the value is not an array, and the vct of type metadata passed by the caller is compared before its `extends` chain is resolved.
- 70f7b34: `vct#integrity` can no longer be made selectively disclosable, as required by SD-JWT VC.
- Updated dependencies [bf9b7c8]
- Updated dependencies [bf9b7c8]
  - @owf/identity-common@0.6.1
  - @owf/token-status-list@0.6.1
  - @sd-jwt/core@0.24.0

## 0.23.2

### Patch Changes

- @owf/identity-common@0.6.0
  - @owf/token-status-list@0.6.0
  - @sd-jwt/core@0.23.2

## 0.23.1

### Patch Changes

- 461f847: Resolving type metadata now fails when a fetched document describes a different `vct` than the one it was fetched for, for the credential's `vct` and for every `extends` value. The `vctValues` of a resolved chain are read from the documents, so before this change whoever hosted a credential's `vct` URL could serve a document claiming any other type, such as `urn:eudi:pid:1`, and the credential matched requests for that type.
  
  A circular `extends` chain that leads back to the credential's own `vct` is now detected when it is reached, instead of one fetch later.
- @sd-jwt/core@0.23.1

## 0.23.0

### Minor Changes

- b4105be: Drop the CommonJS build from all packages; only ESM is now published. All environments targeted by this library support ESM natively. This removes the dual-package hazard that caused `instanceof` checks to fail in Metro/Hermes and similar single-module-system runtimes.

### Patch Changes

- 47e5ca8: Fix the `vct#integrity` and `extends#integrity` checks: the digest is now compared as base64, as defined by W3C Subresource Integrity, instead of hex. When the integrity metadata lists several hashes, only the strongest supported algorithm (`sha256`, `sha384`, `sha512`) is checked and any of its values may match. Integrity metadata without a supported algorithm is rejected.
- Updated dependencies [b4105be]
- Updated dependencies [dacb544]
  - @owf/identity-common@0.5.0
  - @sd-jwt/core@0.23.0
  - @owf/token-status-list@0.5.0

## 0.22.0

### Minor Changes

- 1dd14dc: Pass the verification options to the status list verifier again, e.g. to resolve the key of the status list issuer. Only the time options are applied to the claims of the Status List Token.
  
  `SDJwtVcInstance` and `SDJWTVCConfig` now take the custom verification options as type parameter, like `SDJwtInstance` does, so the options passed to the `verifier` and the `statusVerifier` are typed: `new SDJwtVcInstance<{ statusListKey: KeyObject }>({ statusVerifier: (data, sig, options) => ... })`.

### Patch Changes

- b020b40: `safeVerify` now takes the error code from the `code` set on `SDJWTException` where the error is thrown, instead of matching substrings of the error message. Errors without a code (such as errors thrown by a custom verifier callback) are reported as `UNKNOWN_ERROR`.
  
  **Breaking:** the `SDJWTException` constructor takes an options object instead of positional arguments: `new SDJWTException(message, { details, code, cause })`. Replace `new SDJWTException(message, details)` with `new SDJWTException(message, { details })`. `JwtTimeClaimException` takes the same options, with `details` and `code` required.
  
  In `@sd-jwt/sd-jwt-vc`, `safeVerify` keeps the code of an `SDJWTException` thrown during the status and type metadata checks, for example `STATUS_INVALID` from a custom `statusValidator`, and only falls back to `STATUS_VERIFICATION_FAILED` or `VCT_VERIFICATION_FAILED` for errors without a code.
- 1cd910e: Scope `expectedIssuer`, `expectedSubject`, `expectedVct`, and `maxAgeSeconds` to the issuer-signed SD-JWT payload rather than applying them to the Key Binding JWT or Status List Token. Credential `expectedAudience` and `allowedIssuerAlgorithms` no longer constrain the Key Binding JWT. Use `expectedKeyBindingAudience` to constrain the Key Binding JWT's audience. Issuer algorithm restrictions no longer constrain the Status List Token and its signature remains verified by the configured status verifier.
- f599719: Verify the `typ` header of a Status List Token in JWT format. Token Status List requires the header to be `statuslist+jwt`, and requires a relying party to check it. `application/statuslist+jwt` is accepted too, as RFC 7515 section 4.1.9 requires of a recipient.
  
  - `@owf/token-status-list`: new `verifyStatusListJwtHeader`, which `verifyStatus` now calls before the claims.
  - `@sd-jwt/sd-jwt-vc`: `verify` and `safeVerify` reject a status list token with a missing or wrong `typ` header, before its signature is verified.
- 3b15c07: Expose the values behind failed time and status checks on the thrown exceptions, so callers can tell clock drift apart from an expired or stale token without parsing messages.
  
  - `@sd-jwt/core`: a failed `iat`, `nbf`, `exp` or maximum age check throws a `JwtTimeClaimException` (a subclass of `SDJWTException`). Its `details` (`JwtTimeClaimErrorDetails`) hold the claim, its value, the current time, the allowed clock skew and, for the maximum age check, the maximum age. `SDJWTException` has a new optional `code`, here `JWT_EXPIRED`, `JWT_NOT_YET_VALID` or `JWT_TOO_OLD`; `safeVerify` uses it before falling back to message matching.
  - `@sd-jwt/core`: time check failures of the Key Binding JWT say `Key Binding JWT` instead of `JWT` and carry the new codes `KEY_BINDING_JWT_EXPIRED`, `KEY_BINDING_JWT_NOT_YET_VALID` and `KEY_BINDING_JWT_TOO_OLD`. `safeVerify` reports these codes instead of `KEY_BINDING_SIGNATURE_INVALID`.
  - `@sd-jwt/sd-jwt-vc`: when the status list token fails verification, the `SLException` has the status list URI in `details` and the original exception as `cause`. A credential whose status is not valid fails with code `STATUS_INVALID` and `details` `{ uri, idx, status }`. A custom `statusValidator` receives the URI and index as a second argument.
  - `@owf/mdoc`: the reason of the MSO validity check includes the MSO's validity period and the allowed clock skew.
- Updated dependencies [1dd14dc]
- Updated dependencies [b020b40]
- Updated dependencies [1cd910e]
- Updated dependencies [f599719]
- Updated dependencies [f2aaf3e]
- Updated dependencies [3b15c07]
  - @sd-jwt/core@0.22.0
  - @owf/token-status-list@0.4.2
  - @owf/identity-common@0.4.2

## 0.21.1

### Patch Changes

- a7b5b83: Propagate `ExtendedPayload` generic through `SDJwtInstance.decode`, `keys`, `presentableKeys`, and `getClaims`.
  Add standard RFC 7519 `aud` and `jti` claims to `SdJwtVcPayload`.
- Updated dependencies [833bfbc]
- Updated dependencies [a7b5b83]
  - @sd-jwt/core@0.21.1
  - @owf/identity-common@0.4.1
  - @owf/token-status-list@0.4.1

## 0.21.0

### Minor Changes

- 65a7173: Move `@sd-jwt/core` and `@sd-jwt/sd-jwt-vc` from the `sd-jwt-js` repository into `identity-common-ts`. The `@sd-jwt/*` packages keep their own version line, separate from `@owf/*`.
  
  The packages are now built with `tsdown`, like the other packages in this repository. The CommonJS entrypoint is `dist/index.cjs` (was `dist/index.js`), type declarations are exposed through the `types` export condition, and `@owf/*` dependencies use a caret range (`^`).
- 65a7173: Verify the claims of the Status List Token with `verifyStatusListJwtClaims` from `@owf/token-status-list`. `sub` and `iat` are now required, and `sub` has to match the `uri` of the status list reference. The `currentDate` and `skewSeconds` verifier options are applied to these checks.
  
  The default status list fetcher now compares the `Content-Type` header with `isMediaType`, so a response such as `application/statuslist+jwt; charset=utf-8` is accepted.
  
  Fixes: the status list JWT is verified with `verifier` when no `statusVerifier` is configured, instead of failing with `Verifier not found for status list JWT`.

### Patch Changes

- Updated dependencies [b7e7f15]
- Updated dependencies [e40f6a2]
- Updated dependencies [65a7173]
- Updated dependencies [5934a14]
- Updated dependencies [c55b5d0]
- Updated dependencies [019050d]
- Updated dependencies [0cd489f]
- Updated dependencies [65a7173]
- Updated dependencies [1aa5cb6]
- Updated dependencies [65a7173]
- Updated dependencies [46a42a3]
- Updated dependencies [46a42a3]
- Updated dependencies [65a7173]
  - @owf/identity-common@0.4.0
  - @owf/token-status-list@0.4.0
  - @sd-jwt/core@0.21.0

## [0.20.1](https://github.com/openwallet-foundation/sd-jwt-js/compare/v0.20.0...v0.20.1) (2026-08-29)

### Bug Fixes

- update all deps ([#385](https://github.com/openwallet-foundation/sd-jwt-js/issues/385)) ([c95e1ab](https://github.com/openwallet-foundation/sd-jwt-js/commit/c95e1abfeb39c2814b874396cb03f1b7ef5d478c))

## [0.20.0](https://github.com/openwallet-foundation/sd-jwt-js/compare/v0.1.0...v0.20.0) (2026-06-29)

### Features

- version fixing to current 0.19.0 ([#382](https://github.com/openwallet-foundation/sd-jwt-js/issues/382)) ([d88c631](https://github.com/openwallet-foundation/sd-jwt-js/commit/d88c631fe4c3cefcbc96f268cb9d340296facbba))

## [0.1.0](https://github.com/openwallet-foundation/sd-jwt-js/compare/v0.19.0...v0.1.0) (2026-06-29)

### Bug Fixes

- **core:** reject tampered/unreferenced disclosures and reserved claims ([#380](https://github.com/openwallet-foundation/sd-jwt-js/issues/380)) ([3d8a72a](https://github.com/openwallet-foundation/sd-jwt-js/commit/3d8a72a0a279d67439db038c9c2b52621568b866))
- **sd-jwt-vc:** config param type override in SDJwtVcInstance ([#379](https://github.com/openwallet-foundation/sd-jwt-js/issues/379)) ([fe18c35](https://github.com/openwallet-foundation/sd-jwt-js/commit/fe18c3572055c3307d05f43f738c1d3c3f15de38))

### Features

- allow disabling status verification ([#381](https://github.com/openwallet-foundation/sd-jwt-js/issues/381)) ([c9d73e4](https://github.com/openwallet-foundation/sd-jwt-js/commit/c9d73e4db2a925e5096988fffe7eded62db1b6a7))
