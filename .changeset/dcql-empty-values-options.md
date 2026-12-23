---
'dcql': patch
---

`DcqlQuery.parse` now rejects a claims query with an empty `values` array and a credential set query with an empty option in `options`, with an `empty_array` issue. OpenID4VP 1.0 Section 6.3 requires `values` to be non-empty, and Section 6.2 requires each option to be a non-empty array of identifiers.
