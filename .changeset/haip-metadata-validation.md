---
"@openid4vc/openid4vci": patch
"@openid4vc/openid4vp": patch
---

Add `validateHaipIssuerMetadata` to `@openid4vc/openid4vci`, and `validateHaipAuthorizationRequest` and `validateHaipClientMetadata` to `@openid4vc/openid4vp`. They check issuer and authorization server metadata, a resolved authorization request, and verifier metadata against the requirements of HAIP 1.0 and return every deviation.
