---
'@sd-jwt/sd-jwt-vc': minor
---

**Breaking:** SD-JWT VCs are verified more strictly:

- A header without the `typ` `dc+sd-jwt` fails decoding with a `JoseValidationError` with an `invalid_typ` issue (`INVALID_JWT_FORMAT` in `safeVerify`) instead of an `SdJwtError` with `INVALID_SD_JWT`.
- `getVct` decodes the SD-JWT VC with its disclosures before it verifies the signature, so it needs the `hasher` too.
- `vct` must be a non-empty string in the clear, and `vct#integrity` must not be empty. A credential in which `vct` was selectively disclosed fails decoding with a `JoseValidationError` (`INVALID_JWT_FORMAT` in `safeVerify`) instead of an `SdJwtError` with `INVALID_SD_JWT`.

The `vct#integrity` and `extends#integrity` checks call the hasher with the IANA name of the hash algorithm, such as `sha-256`, as the disclosures do, and a digest that does not match raises an `SdJwtError` instead of a plain `Error`.
