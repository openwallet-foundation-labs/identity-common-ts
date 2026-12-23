---
'dcql': minor
---

`DcqlPresentationResult.fromDcqlPresentation` takes `disableTrustedAuthoritiesMatch`, for a verifier that checks the `trusted_authorities` of the query (OpenID4VP 1.0 Section 6.1.1) itself. Presentations then need no `authority`, and `can_be_satisfied` no longer covers the `trusted_authorities`, so the verifier has to check them. The default is still to match them.
