---
"@openid4vc/openid4vp": patch
---

`resolveOpenid4vpAuthorizationRequest`, `createOpenid4vpAuthorizationRequest` and `validateOpenid4vpAuthorizationRequestPayload` reject a `redirect_uri` with `invalid_request` when the `response_mode` is `direct_post` or `direct_post.jwt`, as OpenID4VP 1.0 Section 8.2 requires. Such a request was accepted before. A verifier that sends both a `redirect_uri` and a `response_uri` must remove the `redirect_uri`.

`submitOpenid4vpAuthorizationResponse` no longer sends a `direct_post.jwt` response to the `redirect_uri` of a request without `response_uri`.
