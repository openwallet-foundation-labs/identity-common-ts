---
'dcql': patch
---

A claims query whose path selects all elements of an array with `null`, such as `['nationalities', null]`, no longer matches an empty array. `DcqlQuery.query` and `DcqlPresentationResult.fromDcqlPresentation` accepted a credential or presentation with an empty array for it, also when the claims query has `values`, while an empty array selects no claim (OpenID4VP 1.0 Section 7.1.1). They now report a `claims_path_not_found` issue for it.
