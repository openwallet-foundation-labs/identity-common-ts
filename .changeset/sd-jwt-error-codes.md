---
'@sd-jwt/core': minor
'@sd-jwt/sd-jwt-vc': minor
---

Every error of `@sd-jwt/core` and `@sd-jwt/sd-jwt-vc` is an `SdJwtError` with an issue for each failure. The code of an issue says what failed, and its path says where: a claim at its own path, e.g. `['exp']`, the Key Binding JWT below `kbJwt`, a disclosure below `['disclosures', index]` and the type metadata of an SD-JWT VC below `typeMetadata`. An error of `@owf/jose` is reported with its issues, and the `JoseError` as `cause`. A Status List Token that can't be fetched is rejected with an `SdJwtError` with its `fetch_failed` issues, which `safeVerify` still reports as `STATUS_LIST_FETCH_FAILED`. The new `SD_JWT_VALIDATION_CODES` are `duplicate_digest`, `unreferenced_disclosure` and `integrity_mismatch`. A failed time check has the `now`, `skewSeconds` and `maxAgeSeconds` it compared in the context of its `expired` or `not_yet_valid` issue. `issue` rejects a disclosure frame whose `_sd` is not an array with an `invalid_argument` issue. A string `_sd` made every claim whose name it contains selectively disclosable.

**Breaking:**

- A JWT or a claim that does not verify throws an `SdJwtError` instead of a `JoseError`. Catch an `SdJwtError` and read the codes of its issues, e.g. `error.findIssue('claim_value_mismatch')`.
- `JwtTimeClaimError`, `toJwtTimeClaimError`, `JwtTimeClaimContext`, `JwtRole`, `JwtTimeClaimErrorCode` and `JwtTimeClaimErrorDetails` are removed. A failed time check is an `SdJwtError` with an `expired` or `not_yet_valid` issue. The `claim` of its details is the path of the issue, `currentDate` is the `now` of its context, and `value` is its `expiredAt` or `validFrom`, or `expiredAt` minus `maxAgeSeconds` for a JWT older than the maximum age.
- The issues of the Key Binding JWT are below `kbJwt`, also for a Key Binding JWT that is not well-formed.
- `SdJwtError.code`, the code `safeVerify` reports, is derived from the issues. `safeVerify` reports the same codes as before. To set it from a callback, such as `status.checkStatusValue`, pass `verificationErrorCode` instead of `code`: `new SdJwtError('Revoked', { code: 'invalid_value', verificationErrorCode: 'STATUS_INVALID' })`. The option `code` is the code of the issue: `SdJwtError` takes `issues`, or the fields of one issue, in its options.
- A credential whose status is not valid is rejected with the `StatusListError` of `@owf/token-status-list`, with a `status_not_valid` issue with `{ idx, status }`, instead of an `SdJwtError` with `details` `{ uri, idx, status }`. `safeVerify` still reports it as `STATUS_INVALID`. The `StatusInvalidErrorDetails` type is removed.
- Type metadata that can't be fetched is a `fetch_failed` issue at `typeMetadata`, instead of a plain `Error`. Type metadata a resolver doesn't return is `unavailable`.
