---
"@openid4vc/openid4vp": patch
---

`resolveOpenid4vpAuthorizationRequest` accepts a `direct_post` or `direct_post.jwt` request without a `response_uri` when the client identifier prefix is `redirect_uri`, as OpenID4VP 1.0 Section 5.9.3 allows. The `response_uri` in the returned `authorizationRequestPayload` is then taken from the `client_id`.
