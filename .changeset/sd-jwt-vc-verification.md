---
'@sd-jwt/sd-jwt-vc': minor
---

**Breaking:** SD-JWT VCs are verified more strictly:

- The header must have `typ` `dc+sd-jwt` or the legacy `vc+sd-jwt`, so a credential issued with `omitTyp` no longer verifies.
- `vct` must be a non-empty string in the clear, and `vct#integrity` must not be empty. A credential in which `vct` was selectively disclosed fails decoding with a `JoseValidationError` (`INVALID_JWT_FORMAT` in `safeVerify`) instead of an `SdJwtError` with `INVALID_SD_JWT`.

The `vct#integrity` and `extends#integrity` checks call the hasher with the IANA name of the hash algorithm, such as `sha-256`, as the disclosures do, and a digest that does not match raises an `SdJwtError` instead of a plain `Error`.
