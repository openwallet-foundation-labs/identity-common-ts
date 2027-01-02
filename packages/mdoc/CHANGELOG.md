# @owf/mdoc

## 0.13.0

### Minor Changes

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

### Patch Changes

- 971993a: Logging a COSE or mdoc structure no longer prints its complete byte strings. `console.log` in Node.js and `JSON.stringify` show the fields of a `CborStructure`, such as `Sign1`, `CoseKey` or `IssuerSigned`, with a byte string as its length and first bytes: `Uint8Array(64) 41664cd7f055a945…`. The private key parameters `d`, `k` and `priv` of a `CoseKey` are shown as `[redacted]`. A `DataItem` and the byte strings of a `TypedMap` are shown as their length.
  
  The output of `JSON.stringify` is only for logging and can't be decoded again. Use `encode()` to store or send a structure.
- 44eb7f3: Support `readerAuthAll` of ISO/IEC 18013-5 second edition (10.2.2, 12.5): signatures over every items request and the `deviceRequestInfo` of a device request.
  
  - `IsoMdocDcApi.createRequest` signs it with the new `readerAuthAll` option, next to or instead of `readerAuth`.
  - `Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` verify it, where they ignored it before. Every signature of a request has to be valid, and a doc request is trusted when the reader of one of the signatures that cover it is. `trustedReaderAuthAllCertificateChain` of a doc request is only set when a reader trusted for it signed the whole request, including its use cases.
  - A `GetTrustedReaderCertificatesCallback` is called for each doc request with the certificate chain of each `ReaderAuthAll`, and then of its own `ReaderAuth`, until one is trusted.
  - `DeviceRequest` has `readerAuthAll`, and its `version` defaults to `'1.1'` with it. `ReaderAuthAll` and `ReaderAuthenticationAll` are the new structures.
  - `DeviceEngagement` has `capabilities`, whose `readerAuthAllSupport` tells a reader whether the mdoc supports `readerAuthAll` (10.2.6).
- 5524896: `ReaderAuth.verify` returns the validated certificate chain of the reader as `trustedReaderCertificateChain`, like `trustedIssuanceChain` for issuers. `Holder.verifyDeviceRequest` returns it for each doc request in `docRequests`, and each doc request `IsoMdocDcApi.parseRequest` returns has it, so a wallet can answer only the doc requests of a trusted reader (ISO/IEC 18013-5 9.1.4 gives each doc request its own reader auth). It is undefined when certificate chain validation is disabled, or when a check of the reader auth failed and the verification callback did not throw. A trusted chain is not returned for a reader auth whose signature or x5t check failed.
- 5524896: `Holder.verifyDeviceRequest` and `ReaderAuth.verify` take a `GetTrustedReaderCertificatesCallback` as `trustedCertificates`, and `IsoMdocDcApi.parseRequest` as `trustedReaderCertificates`. It returns the trust anchors for one doc request from its items request and the certificate chain of its reader auth, for when trust depends on what the reader requests, e.g. the CAs of a RICAL (ISO/IEC 18013-5 second edition Annex F) for the requested docType. When the signature or x5t check of a reader auth fails, its chain check fails without calling it, and it is not called when certificate chain validation is disabled. Returning no certificates fails the chain check, and an error it throws rejects the verification instead of failing a check.
- 469f4d5: **Breaking:** `StatusListValidationError` is removed. Every failure of `@owf/token-status-list` is a `StatusListError`, in JWT and CWT format alike, and the code of its issue says what failed:
  
  - A header, payload or claims that don't validate have their schema and claim codes, such as `claim_value_mismatch` for a `sub` that is not the `uri`. This includes `verifyStatusListJwtClaims`, which threw a `JoseError`, and `StatusListCwt.fromToken` and `verify`.
  - A Status List Token that is not well-formed, a signature that doesn't verify and a header that identifies another signer have the code of the `JoseError` or `CoseError` they were thrown for, e.g. `invalid_signature`, with that error as `cause`.
  - A status list that can't be decompressed, an `idx` outside the list and a status that is not Valid have the codes of `STATUS_LIST_VALIDATION_CODES`, and a fetch that fails has `fetch_failed`, as the `StatusListValidationError` had.
  
  `@owf/mdoc` throws an `InvalidRevocationListError` for a status list in CWT format whose `lst` is not a compressed status list, or that fails verification for another reason than its signature, e.g. a key that does not fit its algorithm.
- Updated dependencies [409fac7]
- Updated dependencies [d553285]
- Updated dependencies [d553285]
- Updated dependencies [409fac7]
- Updated dependencies [971993a]
- Updated dependencies [469f4d5]
- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
- Updated dependencies [962d500]
- Updated dependencies [469f4d5]
- Updated dependencies [469f4d5]
  - @owf/cose@0.13.0
  - @owf/token-status-list@0.13.0
  - @owf/x509@0.13.0
  - @owf/identity-common@0.13.0

## 0.12.0

### Patch Changes

- a301134: Every error class takes its options the same way: `new FooError(message, { details, cause, issues })`. `IdentityError` keeps them, so no error class declares them itself, and its message defaults to the name of the class. For `Oauth2Error` and `Openid4vciError` that replaces `Unknown error occurred.`, and for `OpenidFederationError` an empty message. `IdentityError` is typed by its `Issue` type parameter, its message lists the errors among the issues, and `findIssue(code)` moved to it from `ValidationError`.
  
  `X509Error`, and the `StatusListError` of a status list CWT that does not decode or verify, have the error they were thrown for as `cause` instead of as `details`.
  
  **Breaking:** `IdentityError`, `IdentityCommonError`, `CryptoError`, `X509Error`, `StatusListError`, `AccessCertificateError`, `SchemaMetaError`, `JadesError` and `LoteError` take `details` as an option: `new X509Error(message, { details })` instead of `new X509Error(message, details)`. `PolicyValidationError` and `PolicyOperatorMergeError` take `{ details }` too. `ValidationError` and `CwtClaimVerificationError` take their issues as an option: `new ValidationError(message, { issues })` instead of `new ValidationError(message, issues)`. The `ErrorClass` of `parseWithErrorHandling` gets them the same way. `OpenidFederationError` takes `{ cause }` as its third argument instead of the cause itself.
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
- Updated dependencies [251f217]
  - @owf/identity-common@0.12.0
  - @owf/x509@0.12.0
  - @owf/token-status-list@0.12.0
  - @owf/cose@0.12.0

## 0.11.0

### Minor Changes

- 1d58089: `Mac0` now puts an empty `external_aad` in the MAC_structure when none is passed, as RFC 9052 6.3 requires. It was left out, so tags didn't match other COSE implementations. The device MAC of `@owf/mdoc` now matches the example in ISO/IEC 18013-5 D.5.3.
  
  Tags created with an earlier version without `externalAad` still verify. When a tag doesn't match and no `externalAad` is passed, `Mac0.verifyAuthenticationCode` and `DeviceMac.verify` check it once more against the MAC_structure without `external_aad`.
  
  **Breaking:** earlier versions don't verify a tag created with this version without `externalAad`.
- 1d58089: `Mac0Context` has the same shape as `Sign1Context`. `authenticate` and `verify` get the `CoseKey` passed to the library, and `authenticate` always gets the `algorithm`. The library never reads the key material, so the key can stay in a key management system.
  
  **Breaking:** `Mac0.authenticate` and `Mac0Context` no longer accept a `Uint8Array` key. Pass a `CoseKey`, such as `CoseKey.create({ keyType: KeyType.Oct, k })` for a key held in software, or `CoseKey.create({ keyType: KeyType.Oct, keyId })` for a key in a key management system, and resolve it in the callback. An `algorithm` passed to `Mac0.authenticate` now takes precedence over the `alg` of the key.
  
  **Breaking:** the `CoseKey.privateKey` getter is removed, with `CoseDNotDefinedError`, `CoseKNotDefinedError` and `CoseKeyTypeNotSupportedForPrivateKeyExtractionError`. Read `CoseKey.d` or `CoseKey.k` instead.
- 1d58089: A device MAC (ISO/IEC 18013-5 9.1.3.5) is created and verified with the new `crypto.deviceMac` callback of `MdocContext`, so the device key and the ephemeral reader key can stay in a key management system. It gets the `CoseKey` passed to the library, the public key of the other party, the HKDF salt and info, and the MAC_structure, and returns the HMAC-SHA256 tag. `DeviceMac.authenticateWithKeyAgreement` sets the tag with it.
  
  **Breaking:** `MdocContext` no longer has `crypto.hdkf` and `cose.mac0`, so it takes no raw private keys. Move their key agreement, HKDF and HMAC into `crypto.deviceMac`. Without it, creating a device MAC throws a `DeviceMacNotSupportedError` and verifying one fails. `DeviceMac.createDeviceMacKey` is removed, and so is `SessionEstablishment.decryptedData`, which always threw. The `mac` option of a document in `Holder.createDeviceResponseForDeviceRequest` and `DeviceResponse.createWithDeviceRequest` takes `deviceKey` and `ephemeralReaderKey`, as `DeviceSignedBuilder.tag` now does. `DeviceAuth.verify` takes `ephemeralReaderKey`, and `DeviceMac.verify` takes `key` and `peerPublicKey` without `info`.
- a2fdf7b: The `signature` of a document passed to `DeviceResponse.createWithDeviceRequest` and `Holder.createDeviceResponseForDeviceRequest` takes the `algorithm` of the device signature, the same as `Issuer.sign`. The documents of `IsoMdocDcApi.createResponse` take it as `algorithm` next to `deviceKey`, and the `readerAuth` of `IsoMdocDcApi.createRequest` takes `algorithm` for the reader auth signature. A signing key with another `alg` throws a `SignatureAlgorithmDoesNotMatchSigningKeyAlgorithmError`. Before, the algorithm came from the `alg` of the signing key, so a key without one could not sign.
  
  `DeviceSignedBuilder.sign` signs with its `algorithm`. Before, it put `algorithm` in the protected header but signed with the `alg` of the signing key, and threw for a key without one.
  
  **Breaking:** pass `algorithm` with every device signature and reader auth, for example `signature: { signingKey, algorithm: SignatureAlgorithm.ES256 }`.
- be109ee: `Issuer.sign`, `IssuerSignedBuilder.sign`, `DeviceSignedBuilder.sign`, `DeviceSignedBuilder.tag`, `DeviceResponse.createWithDeviceRequest` and `Holder.createDeviceResponseForDeviceRequest` no longer write the `keyId` of the signing key as a `kid` header in the IssuerAuth, DeviceSignature or DeviceMac. ISO/IEC 18013-5 does not define a `kid` there. A reader identifies the issuer key by the `x5chain` and the device key by the MSO. A `keyId` that only the signer uses, such as the id of the key in a key management system, was sent to the reader.
  
  **Breaking:** a reader that selected the key by `kid` must use the `x5chain` and the MSO instead. To still send a `kid`, create the `IssuerAuth`, `DeviceSignature` or `DeviceMac` with your own `UnprotectedHeaders`.
- 765a3b6: `IssuerAuth.verify` and `verifyStatus`, `IssuerSigned.verify`, `Holder.verifyIssuerSigned` and `DeviceResponse.verify` (per document) now return a status list served as a JWT too. `statusList` is a `VerifiedStatusList`, which `verifyStatusListToken` also returns. `format` tells a CWT from a JWT, and `statusList.statusList` is the list in either format. A CWT has `statusListCwt`. A JWT has the `compact` token, its `header` and `payload`, so a caller can cache it until its `exp` or for its `ttl`. `identifierList` is a `VerifiedIdentifierList` of the same shape, which `verifyIdentifierListToken` also returns, with `format: 'cwt'` and `identifierListCwt`.
  
  **Breaking:** read a CWT status list from `statusList.statusListCwt` instead of `statusList`, and an identifier list from `identifierList.identifierListCwt` instead of `identifierList`. The signer chains moved to `statusList.trustedChain` and `identifierList.trustedChain`, from `trustedStatusListChain` and `trustedIdentifierListChain`. `verifyStatusListToken` and `verifyIdentifierListToken` return the same objects, with `trustedChain` instead of `chain`. `VerifyStatusListTokenResult` and `VerifyIdentifierListTokenResult` are replaced by `VerifiedStatusList` and `VerifiedIdentifierList`. A status list in JWT format without an `x5c` header throws `InvalidRevocationListError` instead of `UnableToExtractX5ChainFromJwtError`, which is removed.
- 8fc034f: `Verifier.verifyDeviceResponse`, `DeviceResponse.verify`, `IsoMdocDcApi.verifyResponse`, `Holder.verifyIssuerSigned`, `IssuerSigned.verify` and `IssuerAuth.verify` take the options for the status check of an mdoc in one `status` option of the new `StatusVerificationOptions` type: `disableValidation` and `maxDecompressedBytes`. The same object can be passed to each of them.
  
  **Breaking:** `disableStatusValidation: true` becomes `status: { disableValidation: true }`, and `maxStatusListDecompressedBytes` becomes `status.maxDecompressedBytes`, or `maxDecompressedBytes` for `IssuerAuth.verifyStatus`.

### Patch Changes

- d40693e: `IssuerAuth.verify`, and with it `IssuerSigned.verify`, `Holder.verifyIssuerSigned`, `DeviceResponse.verify`, `Verifier.verifyDeviceResponse` and `IsoMdocDcApi.verifyResponse`, check the status of an mdoc last. Before, the status list or identifier list of the MSO was fetched before its `validityInfo`, the value digests and the docType of the document were checked, so an expired or not yet valid mdoc made the verifier fetch its status list before rejecting it. Token Status List § 8.3 validates the Referenced Token before its status. A verification callback that does not throw no longer gets a status check, and no list is fetched, for an MSO that failed another check of `IssuerAuth.verify`.
- Updated dependencies [1d58089]
- Updated dependencies [1d58089]
- Updated dependencies [ee6339a]
- Updated dependencies [765a3b6]
  - @owf/cose@0.9.0
  - @owf/token-status-list@0.9.0
  - @owf/identity-common@0.9.0
  - @owf/x509@0.9.0

## 0.10.0

### Minor Changes

- 0f663bf: The status list and identifier list of an mdoc are read within the new `fetchLimits` of `MdocContext` (see `FetchLimits` of `@owf/identity-common`), 16 MiB each by default. Before, an identifier list response of any size was read whole. `MdocContext.fetch` is a `FetchCallback` of `@owf/identity-common` for the new `MdocFetchType`, `'statusList' | 'identifierList'`, and `MdocFetchContext` its `FetchContext`, so an implementation of it does not change.
- f6d2c57: `DocRequestInfo` takes `extensions` and reads them with `getExtension`, e.g. for the `euWrprc` registration certificate of ETSI TS 119 472-2.
- 21cd668: `Verifier.verifyDeviceResponse`, `DeviceResponse.verify`, `IsoMdocDcApi.verifyResponse`, `Holder.verifyIssuerSigned`, `IssuerSigned.verify`, `IssuerAuth.verify` and `IssuerAuth.verifyStatus` take a `maxStatusListDecompressedBytes` option, and `verifyStatusListToken` a `maxDecompressedBytes` option: the size the status list of an mdoc may inflate to, 16 MiB by default. A status list is read in its decompressed bytes, so it takes no more memory than that.
  
  A status list in CWT format that cannot be decompressed throws an `InvalidRevocationListError`, as one in JWT format does, instead of a `StatusListValidationError`.
- 5441d63: With `disableCertificateChainValidation`, `IssuerAuth.verify`, and through it `Verifier.verifyDeviceResponse`, `DeviceResponse.verify`, `IsoMdocDcApi.verifyResponse`, `Holder.verifyIssuerSigned` and `IssuerSigned.verify`, no longer fetch the status list or identifier list of the MSO, and report a `WARNING` check that the status was not checked. Without chain validation, the MSO is only known to be signed with the key of its own certificate, so whoever presented a self-signed MSO could make the verifier request a URI of their choice, and read its status code back from the failed check.
  
  **Breaking:** a verifier that establishes the trust in the issuer itself checks the status by calling `IssuerAuth.verifyStatus` after that, for example `issuerSigned.issuerAuth.verifyStatus({ disableCertificateChainValidation: true }, ctx)`.
- 5fff735: Media types are compared with `isMediaType` and JOSE `typ` values with `isJwtTyp`, both from `@owf/identity-common`. New: `CommonMediaTypes` of `@owf/identity-common`, the media types that are not specific to one specification, and `Oauth2MediaTypes` of `@openid4vc/oauth2`, with the JAR request object media type. JARM accepts its `Content-Type` in any casing. A Key Binding JWT and a registration certificate accept their `typ` in any casing and with the `application/` prefix (RFC 7515 Section 4.1.9).
  
  **Breaking:** `isContentType` and `isResponseContentType` are removed from `@openid4vc/utils`. Replace `isContentType(contentType, value)` with `isMediaType(value, contentType)` and `isResponseContentType(contentType, response)` with `isMediaType(response.headers.get('Content-Type'), contentType)`. `MediaTypes` is renamed to `StatusListMediaTypes` in `@owf/token-status-list` and to `MdocMediaTypes` in `@owf/mdoc`. `ContentType` is removed from `@openid4vc/utils`: use `CommonMediaTypes`, and `Oauth2MediaTypes.AuthorizationRequestJwt` for `ContentType.OauthAuthorizationRequestJwt`. The `expectedContentType` of a `ZodFetcher` is a `string`.
- 04cfd04: Error classes are named `FooError` and zod schemas `zFoo` in all packages.
  
  **Breaking:** `*Exception` is renamed to `*Error`, e.g. `IdentityException` to `IdentityError`, `SDJWTException` to `SdJwtError`, `JwtTimeClaimException` to `JwtTimeClaimError`, `X509Exception` to `X509Error` and `SLException` to `StatusListError`. The `name` of the errors changes with it. Zod schemas are renamed from `FooSchema` (or `fooSchema`) to `zFoo`, e.g. `TypeMetadataFormatSchema` to `zTypeMetadataFormat`, `SchemaMetaSchema` to `zSchemaMeta`, `issuerSignedItemSchema` to `zIssuerSignedItem` and `Iso4217CurrencyCode` to `zIso4217CurrencyCode`.

### Patch Changes

- ec2ed51: `MdlError` of `@owf/mdoc`, and `OpenidFederationError`, `PolicyValidationError` and `PolicyOperatorMergeError` of `@owf/openid-federation`, extend `IdentityError` instead of `Error`. The `name` of an `MdlError` is now its class, where it was `Error`.
- 3127af9: `IssuerAuth.verify` and `ReaderAuth.verify` check a protected `x5t`, if present. It must use SHA-256, as the second edition of ISO/IEC 18013-5 (12.3.4 and 12.5.4) requires, and match the issuer or reader certificate. The new checks are `The x5t in the protected header, if present, must be SHA-256 and match the issuer certificate` and the same for the reader certificate. An IssuerAuth or ReaderAuth without an `x5t` still verifies.
  
  `ReaderAuth.verify` and `Holder.verifyDeviceRequest` now need `crypto` in their context.
  
  `Issuer.sign`, `IssuerSignedBuilder.sign` and the `readerAuth` option of `IsoMdocDcApi.createRequest` accept `includeX5t`. It adds a SHA-256 `x5t` of the leaf certificate to the protected header, as the second edition recommends. It's off by default, because the first edition has only `alg` in the protected header.
  
  `@owf/cose` exports `verifyX5t`, which checks the protected `x5t` of a COSE structure against a certificate, and a `HashAlgorithm` enum with the COSE value of SHA-256.
- 3127af9: When the status of an mdoc can't be verified, the reason of the failed `Status information must be valid` check (and the message `IssuerAuth.verify` throws by default) now names the status list or identifier list and its URI.
- 946d9af: A revocation list in JWT format is verified with `verifyStatusListJwt` of `@owf/token-status-list`. A malformed `x5c` now throws `InvalidRevocationListError` instead of `UnableToExtractX5ChainFromJwtError`. An `idx` outside the status list now throws `InvalidRevocationListError` instead of a plain `Error`.
- Updated dependencies [90614a9]
- Updated dependencies [f6d2c57]
- Updated dependencies [4e50fca]
- Updated dependencies [ec2ed51]
- Updated dependencies [ec2ed51]
- Updated dependencies [90614a9]
- Updated dependencies [0f663bf]
- Updated dependencies [ebd0b4b]
- Updated dependencies [21cd668]
- Updated dependencies [ec2ed51]
- Updated dependencies [3127af9]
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
  - @owf/cose@0.8.0
  - @owf/identity-common@0.8.0
  - @owf/x509@0.8.0

## 0.9.3

### Patch Changes

- 747a242: Support the fully-specified COSE signature algorithms of RFC 9864: `SignatureAlgorithm.ESP256` (-9), `ESP384` (-51) and `ESP512` (-52) from § 2.1, and `Ed25519` (-19) and `Ed448` (-53) from § 2.2. `Sign1.algorithm` accepts them. `coseKeyToJwkClaim.algorithm` and `Sign1.jwaAlgorithm` convert ESP256, ESP384 and ESP512 to the JWA `ES256`, `ES384` and `ES512`, and Ed25519 and Ed448 to the JWA names of the same name. `jwkToCoseKey.alg('ES256')` still returns `ES256` (-7), and `jwkToCoseKey.alg('Ed25519')` returns -19.
  
  `Sign1.sign` and `Sign1.verifySignature` throw `CoseInvalidAlgorithmError` when the key type or curve of the key does not match the algorithm (RFC 9053 § 2.1 and § 2.2, RFC 9864 § 2.1 and § 2.2). ES256, ES384 and ES512 require an EC2 key on P-256, P-384 or P-521, and EdDSA an OKP key on Ed25519 or Ed448. The fully-specified algorithms require the one curve they are defined for. The `alg` of the key is not compared, and RSA algorithms are not checked.
  
  In `@owf/mdoc`, issuer auth, device auth, reader auth, `verifyStatusListToken` and `verifyIdentifierListToken` accept these algorithms. Device auth now verifies through `Sign1.verifySignature`, so the `sign1.verify` callback receives the `alg` of the device signature, and the key check applies to it.
- Updated dependencies [747a242]
- Updated dependencies [057107b]
- Updated dependencies [01b6985]
- Updated dependencies [23f227b]
  - @owf/cose@0.7.0
  - @owf/identity-common@0.7.0
  - @owf/token-status-list@0.7.0
  - @owf/x509@0.7.0

## 0.9.2

### Patch Changes

- aede3c4: `MdocContext.fetch` receives a third argument naming what it is retrieving, `{ type: 'statusList' | 'identifierList' }`, so an implementation can cache or time out per resource. An implementation written with a rest parameter needs its parameters named:
  
  ```diff
  -fetch: (...args) => fetch(...args),
  +fetch: (input, init) => fetch(input, init),
  ```

- bf9b7c8: Accept a status list served as a JWT as a fallback. `verifyStatusListToken` still requests a CWT first, verifies a JWT (ES256/384/512, signer from `x5c`) with the same signer, claim and status checks, and returns it as `statusListJwt` (`IssuerAuth.verify` verifies it but does not return it); `statusListCwt` is now optional and `JwtNotSupportForStatusListError` is deprecated.
- Updated dependencies [bf9b7c8]
- Updated dependencies [bf9b7c8]
  - @owf/identity-common@0.6.1
  - @owf/token-status-list@0.6.1
  - @owf/cose@0.6.1
  - @owf/x509@0.6.1

## 0.9.1

### Patch Changes

- @owf/cose@0.6.0
  - @owf/identity-common@0.6.0
  - @owf/token-status-list@0.6.0
  - @owf/x509@0.6.0

## 0.9.0

### Minor Changes

- 5b19cc4: Match the request information of ISO/IEC TS 23220-4 7.2.1, which the second edition of ISO/IEC 18013-5 takes up, holder side (`Holder.matchDeviceRequest`, `Holder.createDeviceResponseForDeviceRequest`) and verifier side (`matchDeviceRequest`, `Verifier.verifyDeviceResponse`).
  
  Breaking: a device request is now always matched by use cases. `docRequestsAsAlternatives` is replaced by `useCasesSource` and `useCases`, which every match result carries. Without a `deviceRequestInfo`, the doc requests are one mandatory use case (`'allDocRequests'`, the default), or one optional use case each with `treatAmbiguousMultipleDocRequestsAsAlternatives` (`'eachDocRequest'`). A match succeeds when every mandatory use case and at least one use case are satisfied.
  
  - use cases: each `UseCaseMatch` lists the document sets of the use case (`documentSets`) and those whose doc requests are all satisfied (`matchingDocumentSets`), for the holder to pick one, with its `purposeHints`
  - alternative data elements: a requested element is answered by itself or by one of its alternative sets, and the claim lists every option (`options`), in order of preference. A response only discloses an alternative set the holder chooses with `alternatives` on the document it creates, never one that discloses an element it leaves out, and a holder is not offered one that would disclose more than two `age_over_NN` elements in a namespace. The verifier does not report the elements of an alternative set as over-disclosure
  - issuer identifiers: an mdoc only answers a doc request that names issuers when a certificate in its chain has one of them as authority key identifier, reported as `issuer` on the credential or document match. A verifier matches them against the validated chain, never the x5chain, which is unprotected: `Verifier.verifyDeviceResponse` passes the chains it validates, and `matchDeviceRequest` and `Verifier.matchDeviceRequest` take them as `issuerCertificateChains`, without which, as with `disableCertificateChainValidation`, no document satisfies such a doc request. `x509.verifyCertificateChain` of the context must therefore return only the certificates of the path it validated, not the whole x5chain. The certificates are parsed with `@owf/x509`
  - attribution: as a response does not say which document answers which doc request, the verifier match works it out as `attribution`: the doc requests each document answers, and the document set of each use case it is taken to answer. A document may answer every doc request of its docType and of an issuer it accepts, also with elements left out, and one document can answer several. A doc request with `uniqueDocSetRequired` takes one document only: it fails when the response has more documents than such doc requests can take, or when those documents leave it none that satisfies it, and doc requests and use cases that can each be answered but not together fail the match. This is exact and does not depend on the order of the documents. When a document may also answer a doc request without `uniqueDocSetRequired`, it is never counted as a second document for one with it. A document that answers no doc request of the sets the use cases are answered with, nor of a use case the response is not taken to answer, is reported as a `WARNING`, as a holder answers each use case with exactly one document set
  - `Holder.createDeviceResponseForDeviceRequest` throws an `UnsatisfiedDeviceRequestError` for a document of an issuer the doc request does not name, a second document for a doc request with `uniqueDocSetRequired`, a mandatory use case, or every use case, without a document for each doc request of one of its document sets, or a response larger than the smallest `maximumResponseSize`. Without use cases, which doc requests get a document is not checked, as the iOS DC API presents several doc requests as alternatives
  - `docRequestIndex` of a document the holder creates takes several doc requests of its docType: the document discloses what all of them request, and counts as the document of each of them
  - `IsoMdocDcApi`: `createRequest` takes `requestInfo` per doc request and `deviceRequestInfo`, and `createResponse` takes `alternatives` per document
- 448143e: Read and write the request information of ISO/IEC TS 23220-4 7.2.1, which the second edition of ISO/IEC 18013-5 takes up: `ItemsRequest.requestInfo` (`DocRequestInfo`: `AlternativeDataElementsSet`s, issuer identifiers, `uniqueDocSetRequired`, `maximumResponseSize`) and `DeviceRequest.deviceRequestInfo` (`DeviceRequestInfo`: `UseCase`s and their document sets). Unknown keys are ignored and kept, nested ones included, so a request carrying either still re-encodes byte for byte. An invalid value in a known key, or a document set pointing past the doc requests, fails decoding. `DeviceRequest.create` defaults to version `'1.1'` when given a `deviceRequestInfo`, as the second edition of 18013-5 asks.

## 0.8.3

### Patch Changes

- 93f6eff: Read a `status` of `null` in the MSO as absent. ISO/IEC 18013-5 does not allow `null` there, but Apple Wallet's developer mDLs send it, which failed with `Error decoding Status: Expected map, received null`.
- 6d8e998: Report a status list entry that is not Valid as `StatusListEntryNotValidError` with its `uri`, `idx` and `status`, so it can be told apart from a status list that fails verification. It extends `InvalidRevocationListError`. `IssuerAuth.verify` adds it, or a revoked identifier, to the failed check as a `VerificationAssessmentResult`.
- b7002dd: Accept a status list whose `x5chain` is in the unprotected header when a protected `x5t` matches its leaf certificate. ISO/IEC 18013-5 § 12.3.6.3 requires the chain in the protected header, but RFC 9360 allows it with that binding. The context of `IssuerAuth.verify`, `IssuerAuth.verifyStatus` and `verifyStatusListToken` now requires `crypto` to check the `x5t`.
- Updated dependencies [b7002dd]
- Updated dependencies [b4105be]
- Updated dependencies [dacb544]
  - @owf/cose@0.5.0
  - @owf/identity-common@0.5.0
  - @owf/token-status-list@0.5.0

## 0.8.2

### Patch Changes

- 3b15c07: Expose the values behind failed time and status checks on the thrown exceptions, so callers can tell clock drift apart from an expired or stale token without parsing messages.
  
  - `@sd-jwt/core`: a failed `iat`, `nbf`, `exp` or maximum age check throws a `JwtTimeClaimException` (a subclass of `SDJWTException`). Its `details` (`JwtTimeClaimErrorDetails`) hold the claim, its value, the current time, the allowed clock skew and, for the maximum age check, the maximum age. `SDJWTException` has a new optional `code`, here `JWT_EXPIRED`, `JWT_NOT_YET_VALID` or `JWT_TOO_OLD`; `safeVerify` uses it before falling back to message matching.
  - `@sd-jwt/core`: time check failures of the Key Binding JWT say `Key Binding JWT` instead of `JWT` and carry the new codes `KEY_BINDING_JWT_EXPIRED`, `KEY_BINDING_JWT_NOT_YET_VALID` and `KEY_BINDING_JWT_TOO_OLD`. `safeVerify` reports these codes instead of `KEY_BINDING_SIGNATURE_INVALID`.
  - `@sd-jwt/sd-jwt-vc`: when the status list token fails verification, the `SLException` has the status list URI in `details` and the original exception as `cause`. A credential whose status is not valid fails with code `STATUS_INVALID` and `details` `{ uri, idx, status }`. A custom `statusValidator` receives the URI and index as a second argument.
  - `@owf/mdoc`: the reason of the MSO validity check includes the MSO's validity period and the allowed clock skew.
- Updated dependencies [f599719]
- Updated dependencies [f2aaf3e]
  - @owf/token-status-list@0.4.2
  - @owf/cose@0.4.2
  - @owf/identity-common@0.4.2

## 0.8.1

### Patch Changes

- 89bd296: add the EngagementToApp handover of ISO/IEC TS 18013-7 Annex A, so a session transcript for device retrieval to a website can be built and decoded
- @owf/cose@0.4.1
  - @owf/identity-common@0.4.1
  - @owf/token-status-list@0.4.1

## 0.8.0

### Minor Changes

- 83900b6: Enforce the `age_over_NN` limit of ISO/IEC 18013-5 7.2.5, "an mDL reader shall not request more than two age_over_NN data elements", counted per namespace:
  
  - `ItemsRequest.create`, and therefore `IsoMdocDcApi.createRequest`, throws an `AgeOverLimitExceededError` when more than two are requested in a namespace. A decoded request is not checked, so that a holder can report it.
  - `Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` report the limit through the verification callback, so with the default callback a request for more than two throws a `VerificationError`.
  - `Holder.matchDeviceRequest` does not match any credential against a doc request for more than two. The doc request fails with `invalidDocRequest: { failure: 'ageOverLimitExceeded', reason }` and empty `failedCredentials`.
  - `DeviceResponse.createWithDeviceRequest` throws an `AgeOverLimitExceededError` when a document would disclose more than two distinct age attestations in a namespace. Only what is disclosed counts, so a holder can still answer such a request by selecting at most two of them through `elements`.
- 83900b6: Add ISO/IEC TS 18013-7:2025 Annex C (`org-iso-mdoc`) DC API support: `EncryptionInfo`,
  `EncryptionParameters`, `EncryptedResponse` and `EncryptedResponseData` models, optional
  `crypto.hpke` context callbacks, and an `IsoMdocDcApi` API to create/parse requests and
  create/decrypt/verify encrypted responses.
- 83900b6: Add four ISO/IEC 18013-5 conformance checks that verification was missing. All four are reported through the existing `onCheck` callback, so `defaultVerificationCallback` now throws on responses that previously passed:
  
  - **Key authorizations (9.1.3.4).** An mdoc "shall only authenticate response data elements in `DeviceNameSpaces` if the key it is using for mdoc authentication is authorized to authenticate these elements in the `KeyAuthorizations` structure in the MSO", and "the mdoc reader shall validate this authorization as part of validating the mdoc authentication". Creating a response only discloses requested device-signed elements the MSO authorizes, including when it has no `keyAuthorizations` at all: a requested element that can only be answered with an unauthorized value throws a `MissingRequestedElementError`, and unrequested values in `deviceNamespaces` are left out.
  - **Response status (8.3.2.1.2.3, Table 8).** "If the mdoc returns a status code different from 0, it shall not return any documents".
  - **Duplicate element identifiers (8.3.2.1.2.2).** "The mdoc shall not include two or more `IssuerSignedItem` elements with the same `DataElementIdentifier` in a single `NameSpace` and `Document`".
  - **Document docType (9.3.1).** The mdoc reader shall "verify that the DocType in the MSO matches the relevant DocType in the Documents structure". This was only checked when a `deviceRequest` was passed to `DeviceResponse.verify`, and is now checked for every document.
- 83900b6: `DeviceResponse.createWithDeviceRequest` and `IsoMdocDcApi.createResponse` select the elements to disclose the same way `Holder.matchDeviceRequest` matches a credential:
  
  - A requested element the issuer did not sign, but that the device key is authorized for, is disclosed through the `deviceNamespaces` of the document. Before, every requested element had to be issuer-signed.
  - A document can pass `elements` to disclose only some of the requested elements, for instance leaving out the ones the user declined to share. This applies to issuer-signed and device-signed elements alike: only the values in `deviceNamespaces` of selected requested elements are disclosed and authenticated.
  - A requested element that cannot be disclosed throws a `MissingRequestedElementError`, and selecting an element the doc request does not ask for throws an `InvalidElementSelectionError`.
  - Two `age_over_NN` requests answered with the same age attestation (18013-5 7.2.5) have to be selected together or left out together, as leaving out only one would still disclose its answer. Selecting only one throws an `InvalidElementSelectionError`. `disclosedElementIdentifier` on the claims of `Holder.matchDeviceRequest` shows which requests share an attestation.
  - A credential whose MSO docType is not the docType of the doc request it answers throws a `DocTypeMismatchError`, instead of producing a document every reader rejects.
  
  `limitDisclosureToDeviceRequestNameSpaces` is removed. Use `DeviceResponse.createWithDeviceRequest`, with `elements` to disclose a subset of the requested elements.
- 83900b6: `DeviceResponse.createWithDeviceRequest` now takes a `documents` array instead of a single
  `issuerSigned` list with one shared device key, so a response can disclose several documents that
  each bring their own device key and device namespaces. Every document names the doc request it
  answers through `docRequestIndex`, so a request may also be answered partially.
  `Holder.createDeviceResponseForDeviceRequest` takes the same options.
  
  ```ts
  await DeviceResponse.createWithDeviceRequest(
    {
      deviceRequest,
      sessionTranscript,
      documents: [{ issuerSigned, docRequestIndex: 0, signature: { signingKey } }],
    },
    ctx
  )
  ```

- 83900b6: **Breaking:** `DeviceResponse.verify`, `Verifier.verifyDeviceResponse` and `IsoMdocDcApi.verifyResponse` (as `verificationResult`) now return an object instead of an array. The per document results moved to `documents`:
  
  ```ts
  // before
  const results = await deviceResponse.verify(options, ctx)
  
  // after
  const { documents } = await deviceResponse.verify(options, ctx)
  ```

- 83900b6: Remove the `certificate` option of `DeviceSignedBuilder.sign` and `DeviceSignedBuilder.tag`. The device signature and device MAC of ISO/IEC 18013-5 9.1.3 are verified with the device key in the `deviceKeyInfo` of the MSO, so an `x5chain` header on the device auth has no meaning. The builder no longer adds one, like `DeviceResponse.createWithDeviceRequest` already did.
- 83900b6: `Document.errors` is now always an `Errors` instance. `DocumentOptions.errors` takes an `Errors` instead of a `Map<Namespace, ErrorItems>`:
  
  ```ts
  Document.create({
    docType,
    issuerSigned,
    deviceSigned,
    errors: Errors.create({
      errors: new Map([[namespace, ErrorItems.create({ errorItems: new Map([['birth_date', 0]]) })]]),
    }),
  })
  ```
  
  `Errors` gains `errors`, `getErrorItems(namespace)` and `create`, and `ErrorItems` gains `errorItems`
  and `getErrorCode(dataElementIdentifier)`.
- 83900b6: Unify MSO revocation list verification (ISO/IEC 18013-5 second edition § 12.3.6) on the typed CWT
  structures of `@owf/cose`, and complete it.
  
  The status list and identifier list mechanisms now run the same checks instead of each path checking
  a different subset:
  
  - `sub` shall equal the `uri` the list was referenced by, so a list published for one URI can no
    longer be replayed for another under the same trust anchor.
  - `exp` shall be present (§ 12.3.6.3) and shall not have passed; `iat` shall be present and not be
    in the future (subject to `checkFreshness`).
  - Both comparisons accept a `skewSeconds` tolerance, defaulting to 30 seconds and threaded through
    from `IssuerAuth.verify` like the `ValidityInfo` checks.
  - Only `StatusType.Valid` is accepted, per § 12.3.6.1's "no other status besides 'revoked'".
  
  `IdentifierListCwt` is now a `Cwt` subclass built the same way as `StatusListCwt`, rather than a
  wrapper that decoded the payload itself:
  
  - `IdentifierListCwtPayload` extends `CwtPayload`, so `subject`, `issuedAt` and `expirationTime` are
    the inherited registered-claim accessors, narrowed to non-optional by the claims schema. Its
    `verifyClaims` layers the § 12.3.6 rules on the generic CWT claim verification, the way
    `StatusListCwtPayload.verifyClaims` layers the Token Status List ones.
  - `IdentifierListCwtProtectedHeaders` extends `ProtectedHeaders` with `typ` (16) narrowed to
    `application/identifierlist+cwt`, replacing `IdentifierListCwtHeader` and its hand-rolled schema.
    Headers decoded from a token keep the bytes they were signed over.
  - `IdentifierListCwt.verify` checks the signature, the claims and the MSO's identifier in one call,
    mirroring `StatusListCwt.verify`.
  - The `StatusList` claim § 12.3.6.4 forbids is rejected by the claims schema rather than by a
    separate check, so the two mechanisms cannot be mixed in one token.
  
  Breaking:
  
  - `IdentifierListCwtHeader` / `IdentifierListCwtHeaderKey` are replaced by
    `IdentifierListCwtProtectedHeaders` and `RegisteredCwtHeaderClaimKey.Typ`.
  - `IdentifierListCwt.fromBytes` is `IdentifierListCwt.fromToken`, and an `IdentifierListCwt` is
    constructed with `new IdentifierListCwt({ payload, protectedHeaders })` — `typ` is defaulted.
  - `IdentifierListCwt.verifyStatus` takes the `id` only and checks the list membership; the claim
    checks moved to `verifyClaims`.
  - `IdentifierListCwtPayload.create` takes a required `uri` (written as `sub`) and `expirationTime`.
  - A status list without `exp` or `iat` is now rejected rather than accepted.
  - `InvalidAlgorithmError` and `InvalidMessageAuthenticationCode` are removed. Nothing throws them
    any more: the algorithm and MAC failures they reported are now `CoseInvalidSignatureError` from
    `@owf/cose`, mapped onto `InvalidSignatureError`.
  - Requires `@owf/cose` 0.4.0 and `@owf/token-status-list` 0.4.0.
- 83900b6: Fix the issuer checks against the document signer certificate (ISO/IEC 18013-5 7.2.1, 9.3.1):
  
  - `issuing_country` and `issuing_jurisdiction` are compared with the `countryName` and `stateOrProvinceName` in the subject of the document signer certificate, instead of in its issuer. **Breaking:** the `x509.getIssuerNameField` context callback is replaced by `x509.getSubjectNameField`, which returns the fields of the subject distinguished name.
  - `issuing_jurisdiction` is only checked when the document signer certificate has a `stateOrProvinceName`, as the check "is only required if the stateOrProvinceName element is present in the DS certificate". Before, it FAILED for every certificate without one.
  - With `disableCertificateChainValidation`, verification no longer reports a FAILED `Unable to determine a trusted issuance chain` check, so `defaultVerificationCallback` no longer throws. The certificate chain of a status list or identifier list is then not validated either: the list is verified with the key of the leaf of its x5chain, and the revocation status is still checked. Before, verifying a credential with a status always FAILED without chain validation, as there were no trusted status certificates. `IssuerAuth.verifyStatus`, `verifyStatusListToken` and `verifyIdentifierListToken` accept `disableCertificateChainValidation` for the same, and then return no `chain`.
- 83900b6: `Issuer` and `IssuerSignedBuilder` refuse to create a credential that does not conform to ISO/IEC 18013-5:
  
  - Signing throws an `InvalidValidityInfoError` when `validFrom` is before `signed`, or when `validUntil` is not later than `validFrom` (9.1.2.4).
  - Adding an element identifier that is already in the namespace throws a `DuplicateElementIdentifierError` (8.3.2.1.2.2). Before, both elements were added.
  - Adding an element throws when its random digest ID is already used in the namespace. Before, the digest of the first element was silently replaced in the MSO.
- 83900b6: Add `Verifier.matchDeviceRequest` and `Holder.matchDeviceRequest` to match a `DeviceRequest`. The verifier checks whether a `DeviceResponse` satisfies it, and the holder selects which credentials can answer which doc request. Both share the same matching and return the same nested result, so it shows what failed and not just that something failed:
  
  - Per doc request: `success`, and the valid and failed documents (`validDocuments` and `failedDocuments`) or credentials (`validCredentials` and `failedCredentials`).
  - Per document or credential: `success`, a `docType` check and a `claims` check.
  - The `claims` check: `validClaims` and `failedClaims` per requested element (with which `age_over_NN` answered an age request), and for a document the `unrequestedClaims` it disclosed without being asked for them.
  
  Every level is a union on `success`, so checking `success` narrows everything below it: when `match.success` is `true` (and `match.docRequestsAsAlternatives` is `false`), every doc request has at least one valid document or credential, and its checks are successful.
  
  A device request with more than one doc request does not say whether it asks for all of them or for any one of them. By default every doc request has to be satisfied. Set `treatAmbiguousMultipleDocRequestsAsAlternatives: true` (in `matchOptions` for the verifier, top-level for `Holder.matchDeviceRequest`) to treat them as alternatives of which at least one has to be satisfied, a common interpretation until use cases from the second edition of 18013-5 are supported. The result's `docRequestsAsAlternatives` says which way it was matched, and verification then reports a single check for the alternatives instead of one per doc request.
  
  A requested element can be answered issuer-signed, or device-signed when the device key is authorized for it in the MSO. A holder passes a credential as `{ issuerSigned, deviceNamespaces }` to provide the values it can disclose device-signed, and a credential only matches when `DeviceResponse.createWithDeviceRequest` can answer the doc request with the same `deviceNamespaces`. The holder matches as if every element may come from either source. The verifier only accepts issuer-signed elements and requires every element by default. Use `matchOptions` to mark elements optional or allow them from `deviceSigned`, per doc request by `docRequestIndex`:
  
  ```ts
  const match = Verifier.matchDeviceRequest({
    deviceRequest,
    deviceResponse,
    matchOptions: {
      docRequests: [
        {
          docRequestIndex: 0,
          elements: {
            'org.iso.18013.5.1': { portrait: { optional: true } },
            // '*' applies to every element in the namespace
            'com.example.device': { '*': { source: 'deviceSigned' } },
          },
        },
      ],
    },
  })
  ```
  
  `DeviceResponse.verify`, `Verifier.verifyDeviceResponse` and `IsoMdocDcApi.verifyResponse` run the same match when you pass a `deviceRequest`, with the options in `deviceRequestMatchOptions` and the result in `deviceRequestMatch`. A failed match lists every missing element instead of stopping at the first one, and throws a `VerificationError` (which still extends `MdlError`) with the match attached as `error.assessment.result.match`. Match options that do not fit the device request throw an `InvalidDeviceRequestMatchOptionsError` before anything is verified. Elements a document disclosed that no doc request of its docType asked for are reported once per document as a `WARNING`.
- 83900b6: Move `@owf/mdoc` from the `mdoc-ts` repository into `identity-common-ts`. `@owf/mdoc` keeps its own version line, separate from the other `@owf/*` packages.
  
  The package stays ESM-only. Type declarations are exposed through the `types` export condition, and `main` points to the ESM build. `require('@owf/mdoc')` loads the ESM build, which needs a Node.js version that supports `require(esm)` (Node.js 20.19 and later, or 22.12 and later). `@owf/*` dependencies use a caret range (`^`), and the `engines` field is removed.
- 83900b6: `IssuerSigned` now decodes and encodes without `nameSpaces`, so `IssuerSigned.issuerNamespaces` can be `undefined`. 18013-5 requires `IssuerNameSpaces` to have at least one namespace, so when `DeviceResponse.createWithDeviceRequest` discloses no issuer-signed element, `issuerSigned.nameSpaces` is left out instead of encoded as an empty map.
- 83900b6: **Breaking:** `trustedIssuanceChain` in the results of `IssuerAuth.verify`, `IssuerSigned.verify` and `DeviceResponse.verify` is now typed as optional. It was already undefined at runtime when `disableCertificateChainValidation` is set, or when chain validation failed with a verification callback that does not throw, but the type claimed it was always an array.
- 83900b6: Reader auth certificate chain validation is no longer skipped silently. `ReaderAuth.verify`, `Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` now report a FAILED `Reader certificate chain must be trusted` check when a doc request carries reader auth but no trusted reader certificates are provided, so `defaultVerificationCallback` throws. Before, only the signature was verified, and any self-signed reader certificate was accepted.
  
  To only verify the signature, pass `disableCertificateChainValidation: true` to `ReaderAuth.verify` and `Holder.verifyDeviceRequest`, or `disableReaderCertificateChainValidation: true` to `IsoMdocDcApi.parseRequest`.
- 83900b6: Embedded structures that are signed, MACed or hashed (`ItemsRequestBytes`, `DeviceNameSpacesBytes`, `DeviceEngagementBytes`, `EReaderKeyBytes`, `IssuerSignedItemBytes`) are now used with the bytes they were received as, as ISO/IEC 18013-5 8.1 requires, instead of being re-encoded. This fixes reader auth and device auth verification for implementations that encode CBOR differently.
  
  These structures now build on the new `OriginalBytesCborStructure`, which keeps the decoded bytes as `originalBytes` until the structure is modified. Setting or deleting a map entry drops them automatically; call `markModified()` after changing a nested value. `IssuerSignedItem.originalPayloadBytes` is deprecated in favour of `originalBytes`.
- 83900b6: `DeviceEngagement.serverRetrievalMethods` is a single `ServerRetrievalMethod`, as ISO/IEC 18013-5 8.2.1.1 defines `ServerRetrievalMethods` as one map with optional `webApi` and `oidc` entries. Before, it was an array, so a device engagement with server retrieval methods could not be decoded. **Breaking:** pass a `ServerRetrievalMethod` instead of an array to `DeviceEngagement.create`.
  
  `DeviceEngagement.create` also no longer throws for every device engagement.
- 83900b6: Handle versions as ISO/IEC 18013-5 8.1 defines them, where an unknown minor version must not cause an error:
  
  - A mobile security object with any `1.x` version is accepted. Before, only `1.0` was.
  - `DeviceResponse.verify` reports a FAILED `Device Response must have a supported version` check for a version other than `1.x`, instead of only checking that there is a version.
  - `Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` report a FAILED `Device Request must have a supported version` check for a version other than `1.x`.

### Patch Changes

- 83900b6: A `DeviceAuth` must contain either a `deviceSignature` or a `deviceMac` (ISO/IEC 18013-5 9.1.3.4), but decoding and `DeviceAuth.create` accepted one with both. `DeviceAuth.verify` then only verified the `deviceSignature` and ignored the `deviceMac`. Decoding and creating a `DeviceAuth` with both or neither now throws a `ValidationError`, and `DeviceAuth.verify` reports a FAILED `Device Auth must contain either a deviceSignature or deviceMac element, but not both` check for one.
  
  When verifying a device MAC threw an error, `DeviceAuth.verify` also reported a FAILED `Device Auth must contain a deviceSignature or deviceMac element` check. It now only reports the FAILED `Device MAC must be valid` check.
- 83900b6: Fix device MAC authentication (ISO/IEC 18013-5 9.1.3.5), which could neither be created nor verified:
  
  - `DeviceResponse.verify` reported a FAILED `No Device Signature or Device Mac found on Device Auth` check after every device MAC, also a valid one, so `defaultVerificationCallback` threw for every response authenticated with a device MAC.
  - `DeviceResponse.createWithDeviceRequest` with `mac` threw a `CoseInvalidAlgorithmError`, and set the algorithm of the device key instead of HMAC 256/256 in the protected header. It now creates a device MAC with HMAC 256/256.
  - `DeviceSignedBuilder.tag` threw the same error, and derived the `EMacKey` with SHA-256 of the untagged session transcript instead of the `SessionTranscriptBytes`.
  - `DeviceSignedBuilder.tag` throws an `UnsupportedDeviceMacAlgorithmError` for any algorithm other than HMAC 256/256, since `DeviceAuth.verify` rejects any other device MAC.
  
  A session transcript passed as bytes may now be either the `SessionTranscript` or the `SessionTranscriptBytes` (tagged with tag 24) everywhere. Before, the device MAC key was only derived correctly from the tagged bytes. `SessionTranscript.from` normalizes either form.
- 83900b6: Forward the issuer's own `IssuerSignedItemBytes` when presenting a credential, instead of re-encoding each item from its decoded structure. A verifier digests the bytes it receives and compares them to `valueDigests`, so re-encoding made genuine claims from other CBOR encoders fail at the verifier.
- 83900b6: Require the identifier list CWT's `typ` in the COSE protected header (RFC 9596 label 16) instead of as a CWT payload claim. Verification of an mdoc whose MSO carries an `identifierList` status previously failed with `Expected key '16' to be defined` against every issuer that follows the spec, since `typ` is a header parameter — the same place `@owf/token-status-list` writes it on a status list CWT. It is checked before the payload is decoded, so a token of another media type is rejected as such.
  
  Adds `IdentifierListCwtHeader`, a typed structure for the CWT's protected header (`alg`, `x5chain`, `typ`) alongside the existing `IdentifierListCwtPayload`.
- 83900b6: Verify `IssuerSignedItem` digests over the received tag-24 bytes instead of a re-encode, so credentials from other CBOR encoders still pass `isValid`.
- 83900b6: A single certificate in an `x5chain` header is encoded as a byte string instead of an array with one byte string, as RFC 9360 and the examples of ISO/IEC 18013-5 Annex D encode it. This applies to the issuer auth of `Issuer.sign` and `IssuerSignedBuilder.sign`, and the reader auth of `IsoMdocDcApi.createRequest`. A chain of more than one certificate is still an array, and both forms are accepted when decoding.
- Updated dependencies [46a42a3]
- Updated dependencies [b7e7f15]
- Updated dependencies [e40f6a2]
- Updated dependencies [65a7173]
- Updated dependencies [46a42a3]
- Updated dependencies [5934a14]
- Updated dependencies [c55b5d0]
- Updated dependencies [019050d]
- Updated dependencies [46a42a3]
- Updated dependencies [0cd489f]
- Updated dependencies [1aa5cb6]
- Updated dependencies [65a7173]
- Updated dependencies [46a42a3]
- Updated dependencies [46a42a3]
- Updated dependencies [8c4c570]
- Updated dependencies [65a7173]
  - @owf/cose@0.4.0
  - @owf/identity-common@0.4.0
  - @owf/token-status-list@0.4.0

## 0.7.0

### Minor Changes

- 97425f2: Updated MdocContext.mac.sign to MdocContext.mac.authenticate
- 21abd59: refactor: only allow CoseKey for sign1.verify callback
- 4a684ee: Return the `documents`, `trustedIssuanceChains`, `trustedStatusListChains`, `trustedIdentifierListChains`, `statusLists` and `identifierLists` to the user after calling verify.
- 982e9c7: fix: correctly handle detached payload vs payload on sign1 and mac0. The detached payload is not available on the Sign1 and Mac0 classes anymore, and should be provided to the method classes directly. Detached payload cannot be provided anymore when embedded payload is already present. The `mac0` and `sign1` structures are not passed anymore to the context, but the already encoded data is provided.
- 6e82f06: `trustedCertificates` now has been changed into an array of objects. Where each entry contains `{issuance: Uint8Array[], status?: Uint8Array[]}`. To migrate, use `const newtrustedCertificates = [{issuance: oldTrustedCertificates}]`
- 9008cf5: feat: implement identifier-list revocation (ISO 18013-5 2nd ed § 12.3.6).

  - Adds `IdentifierList`, `IdentifierListCwtPayload`, `IdentifierListCwt` modelling the spec's CDDL with `CborStructure` + `typedMap` schemas. `IdentifierList` carries `identifiers: { Identifier => IdentifierInfo }` with optional `aggregation_uri` and RFU keys. `includes()` uses `compareBytes` from `@owf/identity-common`.
  - New enums: `IdentifierListCwtClaimKey` (claim 65530), `CwtClaimKey` (Typ = 16, RFC 9596), `MediaTypes` (IdentifierListCwt = "application/identifierlist+cwt").
  - `IdentifierListCwt` wraps `@owf/cose`'s `Cwt`; `verifySignature` delegates to `cwt.asSign1.verifySignature`. `fromBytes` enforces § 12.3.6.4: `StatusList` claim must be absent; `typ` claim must equal `application/identifierlist+cwt`; payload schema requires `exp`.
  - Wires the identifier-list path into `IssuerAuth.verifyStatus` alongside the existing status-list path. When the MSO carries both mechanisms, both are verified. The identifier-list branch extracts the x5chain from the CWT's protected header, validates the chain against `trustedStatusCertificates`, derives the public key via `ctx.x509.getPublicKey`, verifies the signature via `ctx.cose.sign1.verify`, and throws when the identifier appears in the list. New error types: `UnableToExtractX5ChainFromIdentifierListError`, `InvalidIdentifierListSignatureError`.
  - `IssuerAuth.verifyStatus` now returns `Promise<void>` (was `Promise<Uint8Array | undefined>`) — the matched-cert concept doesn't carry meaning for the status / identifier list paths the way it does for the mdoc issuer chain. `IssuerAuth.verify` / `IssuerSigned.verify` / `Holder.verify` / `DeviceResponse.verify` drop `trustedStatusCertificate` from their return values for the same reason. Returning the full verified chain for audit / compliance is left as a future enhancement.

- d09d284: feat: add `IsoMdocDcApiHandover` for the ISO 18013-7 Annex C `org-iso-mdoc` DC API protocol, with a `SessionTranscript.forIsoMdocDcApi` factory. Shape: `[ "dcapi", SHA-256(CBOR([encInfoB64u, origin])) ]`. Distinct from the OpenID4VP DC API handover; needed when verifying responses from a wallet that answered an `org-iso-mdoc` request (the only protocol Safari on iOS 26 supports).
- 21abd59: only allow CoseKey as return value for getPublicKey

### Patch Changes

- cde2491: Fix `deviceSignature` emitting a malformed `kid` header (`{ 4: undefined }`) when the device signing key has no `keyId`. `DeviceResponse.create` now only sets the `kid` unprotected header when a `keyId` is present, matching `DeviceSignedBuilder`.
- 6dc5052: Constrain generated `DigestID` values to `[0, 2^31 - 1]` as mandated by ISO/IEC 18013-5 §12.3.4. `randomUnsignedInteger` previously used `>>> 0`, producing values in `[0, 2^32 - 1]`; the most significant bit is now masked off so parsers that deserialize `digestID` into a signed/u31 range no longer fail with a CBOR decoding error.
- 5f0b6b6: feat: add support for Node 26
- d22e526: - Check signature on CWT status list, jwt is not checked yet.
  - Allow to pass in `trustedRevocationCertificates` to verify the leaf cert for the status list
  - X5Chain is now added to the protectedheaders instead of the unprotectedheaders
- f1cd55f: fix: resolve bug in selecting status cert based on issuance cert
- d0575f0: Bump `@owf/cose`, `@owf/identity-common`, and `@owf/token-status-list` to `0.3.0-alpha-20260605053037`, and encode the COSE `kid` header (label 4) as a byte string per RFC 8152. The new `@owf/cose` typed-header schema rejects the text-string form previously emitted; bytes was always the spec-compliant encoding.
- cfbf104: chore: update to stable 0.3.x versions of @owf libraries

## 0.6.0

### Minor Changes

- f79518c: feat: support more than one certificate in the certificate chain when signing an mdoc. The `certificate` parameter has been renamed to `certificates` and now expects an array with at least one certificate.
- 153111e: - Major rework of the library, primairly the underlying CBOR structures
  - Includes an `Issuer`, `Holder` and `Verifier` class that should make it easier to issue, hold and verify mDocs
  - More aligned with the specification, w.r.t. naming conventions
  - Simplified additions/modifitcations, so adding newer features will be a lot simpler
- fd7cc00: feat: add new openid4vp session transcript calculation methods.

  NOTE that this introduces breaking chnages since `calculateSessionTranscriptBytesForOid4VpDcApi` has been renamed to `calculateSessionTranscriptBytesForOid4VpDcApiDraft24`. The `calculateSessionTranscriptBytesForOid4VpDcApi` method is now used for the latest (draft29/1.0) session transcript structure.

  In addtion, `calculateSessionTranscriptBytesForOid4Vp` has been renamed to `calculateSessionTranscriptBytesForOid4VpDraft18`. The `calculateSessionTranscriptBytesForOid4Vp` method is now used for the latest (draft29/1.0) session transcript structure.

- 2d5163f: The library has been rewritten to stay closer to the original encoding of cbor structures, which allows for more deterministic re-encoding, and prevents issues with using e.g. numbers in Maps (will become strings). The biggest change is that the constructor of all cbor structures should not be used anymore, and instead you should call `Class.create`. This will properly handle the transformation from user-facing options into the CBOR structure. The constructor is also used for decoding from different formats (e.g. after cborDecode, after validation, etc..), so you SHOULD NOT use these directly as it bypasses validation.

  The output of created mDOCs might be slightly different, but parsing has been implemented with some backwards compatibility in mind to ensure interoperability with 0.5 of this library. Due to the improved validation, there is stricter checking whether the CBOR matches the COSE and mDOC specification. This might cause small issues with other implementations, but the test vectors in this repository compare against several other implementations. Please raise issues if you do encounter any issues.

- 2d5163f: Previously this library copied over the implementation of cbor-x due to React Native incompatiblity issues. With React Native not supporting package exports it can correctly detect the browser build, and we have added back the dependency on the cbor-x library again.
- 0311619: fix: use variable map size for map encoding
- 6c2f153: feat: add a confirable (default 30 seconds) skew for verification of signatures. Especially mobile devices can have some time drift, meaning that a just-issued credential fails verification.
- 15a8efa: Remove support for the CommonJS/CJS syntax. Since React Native bundles your code, the update to ESM should not cause issues. In addition all latest minor releases of Node 20+ support requiring ESM modules. This means that even if you project is still a CommonJS project, it can now depend on ESM modules. For this reason mDOC is now fully an ESM module.

### Patch Changes

- 001b494: - Export the method to limit the disclosures so it can be used by the user without requiring them to set/create a signature
- 2963990: feat: native JS implementation of byte encoding and decoding
- 42b78f8: fix: in the rewrite of 0.5 to 0.6 the issuer sigend item was changed from a map to an object, and the order of the issuer signed item from signed mdoc was not retained anymore. this resulted in errors saying the digest could not be found. The issuer signed item is now correctly encoded as map again, and the order has been fixed to match the ISO 18013-5 specification
- 52d5515: feat: add SessionTranscript for OpenID4VP with Interactive Authorization (OpenID4VCI presentation during issuance)
- 8aba197: Added the SignatureAlgorithm to the Sign1 callback in the context as it is not always defined on the key
- c924f2f: fix: encoding of COSE Keys. An object was used which means the COSE keys were encoded as strings and not numbers
- 3f19ace: fix: always true statement throws error. In the DeviceResponse model there was an always true if statement that throws an error before allowing the creation of the response.
- 3f82155: Fix proximity SessionTranscript by passing rawBytes directly

## 0.5.2

### Patch Changes

- b8c2ad6: feat: support `optional` keyword in PEX input descriptor field

## 0.5.1

### Patch Changes

- 8d7a541: fix: do not include undefined 'expectedUpdate'

## 0.5.0

### Minor Changes

- 4ce7385: rename calculateSessionTranscript methods to calculateSessionTranscriptBytes as they are different things and the bytes are returned
- 04dd7d8: fix: DateOnly does not extend Date anymore as it would lead to issues with instanceof checks

### Patch Changes

- 5b708d2: fix: x5c header as string not array because there's only one certificate according to RFC 9360 (<https://www.rfc-editor.org/rfc/rfc9360.html#section-2-5.4.1>)

## 0.4.1

### Patch Changes

- 34152fd: fix: do not include "undefined" for deviceMac if not used in device response
- 34152fd: fix: update context interface to not allow random callback to be async

  The current code did not await the callback, and thus did not support async random generation. In a future (breaking) change we might update the code to support async random byte generation, but most random byte generators in JavaScript are sync. If you depend on an async random byte generator, please open an issue.

## 0.4.0

### Minor Changes

- 59e3266: fix: do not include age_over_NN attributes by default
- e54a767: - Remove magic surrounding the date type, this means that when you provide the input for an mdl, make sure that the `birth_date`, `driving_privileges[n].issue_date` and `driving_privileges[n].expiry_date` are of class `DateOnly` and `issue_date` and `expiry_date` are of type `Date`.

### Patch Changes

- 4187667: feat: add OID4VP DC API session transcript calculation
- ff41f06: Include different age*over_NN values and exclude age_over*<CURRENT_AGE>

## 0.3.0

### Minor Changes

- 65fcc93: feat: support ISO 18013-7 Draft 2024-03-12.

  This mostly changes the structure of the calculated session transcript bytes for usage with the Web API or OpenID4VP. This is a breaking change and incompatible with older versions of this library.

## 0.2.39

### Patch Changes

- d3cee49: fix: use null for payload instead of undefined
- d3cee49: fix: correctly handle map vs object

## 0.2.38

### Patch Changes

- 9df25d9: build: publish dist

## 0.2.37

### Patch Changes

- 43becf8: refactor: restructure repo
