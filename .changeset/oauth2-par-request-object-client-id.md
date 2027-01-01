---
"@openid4vc/oauth2": patch
---

`parsePushedAuthorizationRequest` rejects a request object whose `client_id` is not the `client_id` parameter of the pushed request with `invalid_request` (RFC 9101 Section 6.3). A pushed request without the parameter is still accepted (RFC 9126 Section 3).
