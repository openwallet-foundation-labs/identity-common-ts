---
'dcql': minor
---

`DcqlPresentationResult.fromDcqlPresentation` takes a `rejectIndexedClaimsPaths` option. A claims path that selects an array element by its index, such as `['nationalities', 0]`, matches any element of the array in a presentation, as undisclosed elements are removed from it and the other elements move. With the option, such a claims query fails with a `claims_path_index_unverifiable` issue instead, so a verifier that relies on the position can refuse it. The behavior without the option is unchanged and now documented.
