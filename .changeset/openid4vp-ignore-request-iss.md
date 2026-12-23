---
"@openid4vc/openid4vp": patch
---

`verifyJarRequest` and `resolveOpenid4vpAuthorizationRequest` ignore the `iss` of a request object, as OpenID4VP 1.0 Section 5 requires. A request signed by a DID was rejected when its `iss` was not that DID, for example when it was the `client_id` with its prefix. A relative `kid` is now resolved against the DID of the `client_id` instead of the `iss`.
