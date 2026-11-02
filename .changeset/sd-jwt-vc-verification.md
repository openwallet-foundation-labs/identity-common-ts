---
'@sd-jwt/sd-jwt-vc': minor
---

BREAKING: SD-JWT VCs are verified more strictly:

- The header must have `typ` `dc+sd-jwt` or the legacy `vc+sd-jwt`, so a credential issued with `omitTyp` no longer verifies.
- `vct` must be in the clear. A credential in which `vct` was selectively disclosed fails decoding with a `JoseValidationError` (`INVALID_JWT_FORMAT` in `safeVerify`) instead of an `SdJwtError` with `INVALID_SD_JWT`.
- `safeVerify` no longer fetches the status list or type metadata of a credential that did not verify.

The `vct#integrity` and `extends#integrity` checks call the hasher with the IANA name of the hash algorithm, such as `sha-256`, as the disclosures do, and a digest that does not match raises an `SdJwtError` instead of a plain `Error`.
