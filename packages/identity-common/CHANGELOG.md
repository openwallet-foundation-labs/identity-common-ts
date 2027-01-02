# @owf/identity-common

## 0.13.0

### Minor Changes

- fa3aefb: An error with one issue takes the fields of that issue as its options, e.g. `new JoseError(message, { code: 'invalid_signature', cause })`. The `code` types the `context`. The issue gets the message of the error, an empty `path` and the severity `error`, unless given. New shared codes: `invalid_argument`, `invalid_signature`, `key_not_found` and `untrusted_signer`, and `unavailable` for a check that could not get what it needs other than by a fetch (`fetch_failed`), e.g. a callback that throws. Decoding base64, base64url, hex, UTF-8 or a JWT throws an `IdentityCommonError` with an `invalid_format` issue for the format, and a schema that can't be converted throws one with `invalid_argument`.
  
  **Breaking:** `IdentityErrorOptions` is a union type. Combine it with `&` where an interface extended it.

### Patch Changes

- 962d500: `findIssue` of `IdentityError` also takes a list of codes, and returns the first issue with one of them. With a `path` as second argument it only returns an issue at exactly that path, and `findIssue(undefined, path)` returns the first issue at the path, whatever its code.
- f9ae252: `omitUndefined` returns a copy of an object without its `undefined` properties, to spread it over defaults.
- 5744905: The new `zUrl` schema accepts an absolute URL, such as an `https` URL or a DID URL, and keeps it as given. Unlike `z.url()`, which trims the value and drops a tab or line break in it, it rejects a value with whitespace, a control character, a backslash or an invisible character such as a zero-width space anywhere (RFC 3986 section 2), with an `invalid_format` issue.

## 0.12.0

### Minor Changes

- a301134: Every error class takes its options the same way: `new FooError(message, { details, cause, issues })`. `IdentityError` keeps them, so no error class declares them itself, and its message defaults to the name of the class. For `Oauth2Error` and `Openid4vciError` that replaces `Unknown error occurred.`, and for `OpenidFederationError` an empty message. `IdentityError` is typed by its `Issue` type parameter, its message lists the errors among the issues, and `findIssue(code)` moved to it from `ValidationError`.
  
  `X509Error`, and the `StatusListError` of a status list CWT that does not decode or verify, have the error they were thrown for as `cause` instead of as `details`.
  
  **Breaking:** `IdentityError`, `IdentityCommonError`, `CryptoError`, `X509Error`, `StatusListError`, `AccessCertificateError`, `SchemaMetaError`, `JadesError` and `LoteError` take `details` as an option: `new X509Error(message, { details })` instead of `new X509Error(message, details)`. `PolicyValidationError` and `PolicyOperatorMergeError` take `{ details }` too. `ValidationError` and `CwtClaimVerificationError` take their issues as an option: `new ValidationError(message, { issues })` instead of `new ValidationError(message, issues)`. The `ErrorClass` of `parseWithErrorHandling` gets them the same way. `OpenidFederationError` takes `{ cause }` as its third argument instead of the cause itself.
- 1c36ed7: A failed fetch of an external resource is reported with the new validation code `fetch_failed`. Its context has the `type` of resource, the `url` and the `failure` (`request`, `status`, `too_large` or `content_type`). Its message includes the reason, e.g. `fetch failed (getaddrinfo ENOTFOUND example.org)`, but not the `url`.
  
  - `fetchStatusList` and `IdentifierListCwt.fetch` throw an error with this issue, and a failed mdoc status check has it in its `issues`.
  - SD-JWT VC verification reports it as `STATUS_LIST_FETCH_FAILED` instead of `STATUS_VERIFICATION_FAILED`.
  - `errorMessageWithCause` gives the message of an error with that of its `cause`.
  - `isFetchFailedRequestError` tells whether an error of `fetchWithLimits` or `fetchAndParse` is for a request that failed, e.g. on DNS or the connection, rather than for the response it got.
  
  **Breaking:** `fetchWithLimits`, `fetchAndParse` and the `@openid4vc/utils` fetchers throw an `IdentityCommonError` with the `fetch` error as `cause`, instead of that error or a `FetchError`. `fetchStatusList` throws a `StatusListValidationError` instead of a `StatusListError`. The registration certificate code `status_list_unavailable` is now `fetch_failed`. Check for it with `findIssue('fetch_failed')`.
- d31460d: New: the validation code `unsupported`, for a value or feature the library does not implement, with the `supported` values as context. `DcqlQuery.parse` reports a credential query `format` it does not implement as `unsupported` instead of `invalid_value`.

### Patch Changes

- 620dce6: `validationErrorMessage`, and so the message of a `ValidationError`, escapes the control characters in the path and message of an issue, e.g. a line break as `\n`, and lists at most five errors at each level. A key of a record in the input can therefore no longer start a line of its own in a log, and the message no longer grows with the number of errors. A path segment longer than 200 characters, and an issue message longer than 1000, is cut off.
  
  The new `errorMessageValue` escapes and cuts off a value in the same way, for an error message that includes a value of the input.

## 0.9.0

### Minor Changes

- ee6339a: `IdentityError` and `Oauth2Error` take a `sensitive` option for values that must not end up in logs, such as an expected `state`. They are kept on `error.sensitive`, which is not enumerable, so they are left out of the message and of a serialized or logged error. Call `setIdentityCommonConfig({ includeSensitiveErrorDetails: true })` to add them to the message, for example in tests or for debugging.
  
  The `state` mismatch error of `validateOpenid4vpAuthorizationResponsePayload` no longer puts the expected and received `state` in its message, but passes them as `sensitive`.

## 0.8.0

### Minor Changes

- 0f663bf: Add `fetchWithLimits` and `fetchAndParse`, through which the packages of this repository fetch. They read the body of a response within a maximum size, and return a `Response` that holds the body in memory. `fetchAndParse` also parses the body of a 2xx response, e.g. with a zod schema or into a class instance, and rejects a 2xx response of a media type it does not accept.
  
  A package takes a `fetch` (`FetchCallback`) and `fetchLimits` (`FetchLimits`), both generic in the types the package fetches. The fetch callback gets what is fetched as its third argument, `{ type }`, e.g. `statusList` or `jwks`, so it can apply its own policy per type and does not have to limit the size of the response. The global `fetch` still fits. `FetchLimits` sets `maxResponseBytes` for every type and `maxResponseBytesByType` per type. Without either, a package sets the default for the type, such as 16 MiB for a status list, and otherwise a response is at most 10 MiB.
- ebd0b4b: `zTyp` compares the `typ` as RFC 7515 section 4.1.9 does: in any casing, and with or without the `application/` prefix. `parseWithErrorHandling` takes an optional error class to throw. An issue whose context has only optional members no longer needs `context: {}`. New: the codes `claim_missing`, `claim_value_mismatch`, `invalid_crit` and `unsupported_crit`, `ValidationError.findIssue(code)`, `isJwtTyp`, `zNonEmptyString`, `zBase64Url` and `MarkOptional`.
- 21cd668: `bytesToString` takes a `stripByteOrderMark` option to remove a leading byte order mark, as `Response.text()` does.
- ec2ed51: `@owf/identity-common` exports `ValidationError`, which carries the validation `issues` of a value that does not validate, and `parseWithErrorHandling`, which parses with a zod schema and throws it. It also exports `zNumericDate`, `BaseSchema` and `zodErrorMap`, an error map to pass per parse. `parseWithSchema` without `codes` gives a custom issue that has no code `invalid_value` instead of throwing. With it, the messages of zod leave out their prefix, e.g. `Invalid input:`, as the code says it. An issue can have `pathLabels`, the path as a reader knows it, which the message of a validation error shows. The schema code `missing` is now `missing_value`, with the `expected` value as context. A union that no member matches has the issues of each member as `branches`, and a discriminated union the allowed discriminator values. A validation error message lists the members of such a union as numbered options, named by the labels of `unionParams(message, labels)`. New: `SchemaParseResult`. The output of `zTyp` is a `string`, so compare it with `isJwtTyp`.
  
  BREAKING: `@owf/cose` throws `CoseValidationError` instead of `ValidationError`. It extends the `ValidationError` of `@owf/identity-common`, whose `issues` replace `zodError`. Its issues have the CBOR keys as `path` and their names as `pathLabels`, and the unexpected keys of a map are one `unrecognized_keys` issue at the map, as zod reports them for an object. `@owf/cose` also no longer configures zod globally with `z.config` when it is imported, and no longer depends on `zod-validation-error`.
- cb487f1: Validation issues have typed codes with their context, and a failed validation throws an error with the same `issues`.
  
  - `@owf/identity-common`: issue codes are a closed union, so `issue.code === 'expired'` narrows the context. Schema issues get a code of `SCHEMA_VALIDATION_CODES` (`missing_value`, `invalid_type`, `invalid_value`, `too_small`, …) instead of the zod code. New: `ValidationIssues`, `parseWithSchema`, `addValidationIssue` and `zTyp`. `@owf/identity-common` now depends on zod.
  - Each package throws its own validation error with `issues`: `TrustedListValidationError`, `LoteValidationError`, `RegistrationCertificateValidationError` and `AccessCertificateValidationError`. Each extends the `ValidationError` of `@owf/identity-common`, not the error of its package.
  - `createAccessCertificate` reports all invalid options at once, with a path into the options.
  - `checkOverAsking` parses the DCQL query with the `dcql` library. A query it rejects gets the issues of `dcql`, with their location in the query and a code of `DCQL_VALIDATION_CODES` or a schema code. A credential query needs an `id`, and the `namespace`/`claim_name` form of earlier drafts gives an `invalid_query` issue (OpenID4VP 1.0 section 6).
  
  **Breaking:** `*Exception` is renamed to `*Error` in these packages, e.g. `WRPRCException` to `WRPRCError`. Zod schemas are named `zFoo` instead of `FooSchema`, e.g. `zTrustedList`. `@owf/identity-common` no longer exports `ValidationIssueParams` and `SchemaIssue`: add an issue with a code in a zod refinement with `addValidationIssue`. `schemaIssueToValidationIssue` takes a zod issue.
- 5fff735: Media types are compared with `isMediaType` and JOSE `typ` values with `isJwtTyp`, both from `@owf/identity-common`. New: `CommonMediaTypes` of `@owf/identity-common`, the media types that are not specific to one specification, and `Oauth2MediaTypes` of `@openid4vc/oauth2`, with the JAR request object media type. JARM accepts its `Content-Type` in any casing. A Key Binding JWT and a registration certificate accept their `typ` in any casing and with the `application/` prefix (RFC 7515 Section 4.1.9).
  
  **Breaking:** `isContentType` and `isResponseContentType` are removed from `@openid4vc/utils`. Replace `isContentType(contentType, value)` with `isMediaType(value, contentType)` and `isResponseContentType(contentType, response)` with `isMediaType(response.headers.get('Content-Type'), contentType)`. `MediaTypes` is renamed to `StatusListMediaTypes` in `@owf/token-status-list` and to `MdocMediaTypes` in `@owf/mdoc`. `ContentType` is removed from `@openid4vc/utils`: use `CommonMediaTypes`, and `Oauth2MediaTypes.AuthorizationRequestJwt` for `ContentType.OauthAuthorizationRequestJwt`. The `expectedContentType` of a `ZodFetcher` is a `string`.
- 04cfd04: Error classes are named `FooError` and zod schemas `zFoo` in all packages.
  
  **Breaking:** `*Exception` is renamed to `*Error`, e.g. `IdentityException` to `IdentityError`, `SDJWTException` to `SdJwtError`, `JwtTimeClaimException` to `JwtTimeClaimError`, `X509Exception` to `X509Error` and `SLException` to `StatusListError`. The `name` of the errors changes with it. Zod schemas are renamed from `FooSchema` (or `fooSchema`) to `zFoo`, e.g. `TypeMetadataFormatSchema` to `zTypeMetadataFormat`, `SchemaMetaSchema` to `zSchemaMeta`, `issuerSignedItemSchema` to `zIssuerSignedItem` and `Iso4217CurrencyCode` to `zIso4217CurrencyCode`.

### Patch Changes

- ec2ed51: Fix `instanceof` for subclasses of `IdentityError`. It set the prototype of every instance to `IdentityError.prototype`, so `new MyError() instanceof MyError` was false unless `MyError` set its prototype again, and always false for a subclass of `MyError`.
  
  A subclass that does not set its own `name` is now named after its class rather than `IdentityError`.

## 0.7.0

### Minor Changes

- 23f227b: Validators return one list of issues of one shape, so the validators of trusted lists, LoTEs, registration certificates and access certificates can be consumed the same way, for example to show which element of a parsed document conforms and which does not.
  
  **Breaking:** `validateTrustedList`, `validateTrustedListProfile`, `validateLoTE`, `validateLoTEProfile`, `validateWRPRC`, `validateWRPRCPayload`, `validateWRPRCJWTHeader`, `validateLegalPersonWRPRC`, `validateNaturalPersonWRPRC` and `validateAccessCertificate` return `{ valid, issues }` instead of `errors` and `warnings`. Use `validationErrors(result)` for the errors only.
  
  - `@owf/identity-common` adds:
    - `ValidationIssue` (`severity`, `code`, `path`, `message`, and an optional `requirement` and `context`) and `ValidationResult`. The severity is `error`, `warning` or `info`, and only errors make a result invalid. The `path` holds property names and array indices as numbers, and is empty for an issue about the value as a whole.
    - `VALIDATION_CODES`, codes for checks that recur across specifications (`invalid_typ`, `expired`, `not_yet_valid`, `expires_before_issued`), each with a typed context in `ValidationIssueContexts`, e.g. `{ expected, actual }` for `invalid_typ`. `ValidationIssueOf<Code>` types the issues of a validator, so checking the code narrows the context.
    - `schemaIssueToValidationIssue` for zod and other schema issues. A custom zod issue whose `params` are `ValidationIssueParams` gets their code, severity, requirement and context.
    - `toValidationResult`, `validationErrors`, `hasValidationErrors` and `prefixIssuePaths`.
  - Schema issues carry the zod issue code. `@owf/eudi-tl` adds `TRUSTED_LIST_VALIDATION_CODES` and `@owf/eudi-lote` adds `LOTE_VALIDATION_CODES`, the codes of their profile checks.
  - `validateLoTEProfile` no longer adds a summary error for the document as a whole. A document whose `LoTEType` matches none of the profiles gets an `unexpected_lote_type` issue for each profile.
  - `@owf/eudi-registration-certificate`: the issues carry the ETSI TS 119 475 requirement where a check has one. A `typ` other than `rc-wrp+jwt` is reported as `invalid_typ`, and `exp` at or before `iat` as `expires_before_issued` (before: `exp_before_iat`, and `WRPRC_VALIDATION_CODES.EXP_BEFORE_IAT` is now `EXPIRES_BEFORE_ISSUED`). `ValidationError` is removed.
  - `@owf/eudi-access-certificate`: the issues carry a `path` into the access certificate, e.g. `['certificate', 'subject', 'organizationIdentifier']`. The values of `ACCESS_CERTIFICATE_VALIDATION_CODES` are now in lower case, such as `missing_policy`, and `expired` and `not_yet_valid` carry the date as context.

## 0.6.2

No changes in this release.

## 0.6.1

### Patch Changes

- bf9b7c8: Add `createAcceptHeader`, which asks for media types in order of preference with decreasing `q` values, never below 0.1, and drops duplicates. `createZodFetcher` now uses it, so `@openid4vc/utils` depends on `@owf/identity-common`.

## 0.6.0

No changes in this release.

## 0.5.0

### Minor Changes

- b4105be: Drop the CommonJS build from all packages; only ESM is now published. All environments targeted by this library support ESM natively. This removes the dual-package hazard that caused `instanceof` checks to fail in Metro/Hermes and similar single-module-system runtimes.

## 0.4.2

No changes in this release.

## 0.4.1

No changes in this release.

## 0.4.0

### Minor Changes

- b7e7f15: Add `dateToSeconds`, `secondsToDate` and `nowInSeconds` to `@owf/identity-common`, and use them in `@owf/eudi-wrprc` in place of inline `* 1000` and `/ 1000` arithmetic.
  
  Type the codes that `validateWRPRCPayload` emits. `WRPRC_VALIDATION_CODES` and the `WRPRCValidationCode` union are exported, so a calling application can branch on a specific failure instead of matching message text. The `code` field stays open to strings because schema issues forward zod's own codes. `ValidationError` and `ValidationResult` are now exported as well.
- 65a7173: Add `base64urlDecodeJson` to `@owf/identity-common`, and use it in `decodeJwt`. Bytes that are not valid UTF-8 are now rejected instead of being decoded to a different string, and invalid base64url, UTF-8 or JSON in a JWT header or payload all throw `IdentityCommonException('Invalid JWT as input')`, without exposing parser details.
  
  `@sd-jwt/core` now uses these functions from `@owf/identity-common` for decoding JWTs and disclosures, instead of its own implementation. Errors are still thrown as `SDJWTException` with the same messages.
- 65a7173: Build all base64, base64url, UTF-8 and JSON encoding on a single implementation in `@owf/identity-common`.
  
  - `base64` and `base64url` share one codec. Decoding input with an impossible length (a single trailing character) now throws instead of returning a corrupt byte.
  - `stringToBytes` and `bytesToString` use `TextEncoder` and `TextDecoder`, which must now be available in the environment (see the React Native notes in the README). `bytesToString` and `base64urlDecode` accept `{ fatal: true }` to throw on invalid UTF-8 instead of replacing it.
  - `base64urlDecodeJson` and `decodeJwt` build on these layers.
  
  `@owf/crypto`, `@owf/eudi-jades`, `@owf/eudi-sca` and `@owf/token-status-list` use these functions instead of their own `TextEncoder`, `TextDecoder` and `JSON.parse` calls. JSON decoded from base64url (JAdES headers and `etsiU` values, transaction data, and status list token payloads) is now strict about UTF-8.

### Patch Changes

- 5934a14: Add `extractMediaType` and `isMediaType` to `@owf/identity-common` for comparing `Content-Type` header values against expected media types, ignoring casing and parameters.
  
  `fetchStatusList` now uses `isMediaType` instead of an exact string match on the `Content-Type` response header, so a status list served as e.g. `application/statuslist+jwt; charset=utf-8` or `Application/StatusList+CWT` is no longer rejected.

## 0.3.2

## 0.3.1

## 0.3.0

### Patch Changes

- 353df0c: feat: add hex parser

## 0.2.0

### Minor Changes

- 7ef6497: Migrate reusable packages from sd-jwt-js

  - **@owf/identity-common**: Add shared types (JwtPayload, Signer, Verifier, Hasher, etc.), base64url utilities, and JWT decoding
  - **@owf/crypto**: Add Web Crypto API wrappers (ES256/384/512 key generation, signing, verification) and SHA-256/384/512 hash functions
  - **@owf/token-status-list**: Add core StatusList class with bitstring compression/decompression (1/2/4/8-bit), JWT transport layer, and CWT/CBOR transport layer for Token Status Lists (draft-ietf-oauth-status-list)

### Patch Changes

- b79d4ba: align package json for export
- f50ec6e: add lote package

  add package-specific exception classes (`CryptoException`, `LoTEException`, `IdentityCommonException`) extending a shared `IdentityException` base class in `@owf/identity-common`, replacing plain `Error` throws across all packages. Refactor `SLException` to also extend `IdentityException`.

- 293e5ec: Also include commonjs builds

## 0.1.0

### Minor Changes

- 7ef6497: Migrate reusable packages from sd-jwt-js

  - **@owf/identity-common**: Add shared types (JwtPayload, Signer, Verifier, Hasher, etc.), base64url utilities, and JWT decoding
  - **@owf/crypto**: Add Web Crypto API wrappers (ES256/384/512 key generation, signing, verification) and SHA-256/384/512 hash functions
  - **@owf/token-status-list**: Add core StatusList class with bitstring compression/decompression (1/2/4/8-bit), JWT transport layer, and CWT/CBOR transport layer for Token Status Lists (draft-ietf-oauth-status-list)

### Patch Changes

- f50ec6e: add lote package

  add package-specific exception classes (`CryptoException`, `LoTEException`, `IdentityCommonException`) extending a shared `IdentityException` base class in `@owf/identity-common`, replacing plain `Error` throws across all packages. Refactor `SLException` to also extend `IdentityException`.
