---
'@sd-jwt/sd-jwt-vc': minor
'@owf/eudi-attestation-schema': minor
---

Type metadata supports the array indices in claim paths of SD-JWT VC draft -28 (Section 5.6.1).

- `zClaimPath` accepts non-negative integers, which select the element at that index of an array, and rejects an empty path. Before, type metadata with an index in a path was rejected as a whole.
- `verifyClaimsAgainstTypeMetadata` and `SdJwtVcInstance.verifyTypeMetadata` check `sd` and `mandatory` for the element at an index. An array element that is not disclosed counts as selectively disclosable, so a path with `sd: 'never'` that selects it is in `invalidSelectivelyDisclosableClaims` (Section 5.6). A decoy digest looks the same, so issuers must not add decoy digests to such an array. A path that does not fit the credential, such as an index into a string, is still only reported for a mandatory claim, although Section 5.6 requires the credential to be rejected.
- `aka_vcts` is a registered claim (Section 2.2.2.3) and no longer in `extraClaims`.
- The display objects of a type and of a claim have a typed `dir`: `ltr`, `rtl` or `auto` (Sections 5.5 and 5.6.2). Another value is dropped.

**Breaking:** the type `ClaimPath` is `(string | number | null)[]`, where it was `(string | null)[]`. Handle a number in the `path` of a claim, and in the paths of a `TypeMetadataVerificationResult`, as an array index. Type metadata with an empty `path` is rejected.
