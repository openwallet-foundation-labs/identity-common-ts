---
'@openid4vc/openid4vp': minor
---

Add experimental support for authorization responses that are encrypted with HPKE, such as `HPKE-0` (OpenID4VP 1.1 Section 8.3.1 and HAIP 1.1). See the README for how to enable it.

`createOpenid4vpAuthorizationResponse` throws an `Oauth2ServerErrorResponseError` with `invalid_request` when the response encryption key has no supported `alg`, instead of an `Oauth2Error`. The `nonce` of its `jarm.encryption` is now optional.

**Breaking:** A response whose `alg` is not the `alg` of its key in the request is rejected, also without HPKE (OpenID4VP 1.0 Section 8.3).
