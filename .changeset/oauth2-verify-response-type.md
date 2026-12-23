---
"@openid4vc/oauth2": patch
---

`verifyAuthorizationRequest`, and with it `verifyPushedAuthorizationRequest`, rejects a `response_type` that is not in the `response_types_supported` of the authorization server metadata with an `unsupported_response_type` error, as in RFC 6749 Section 3.1.1. It is not checked if the metadata has no `response_types_supported`. Adds `Oauth2ErrorCodes.UnsupportedResponseType` and `response_types_supported` to `AuthorizationServerMetadata`.
