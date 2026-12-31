---
"@openid4vc/oauth2": patch
---

`Oauth2AuthorizationServer` can handle an authorization request that was not pushed. `parseAuthorizationEndpointRequest` parses the url of a request to the authorization endpoint and tells apart plain parameters (RFC 6749 Section 4.1.1), a request object in `request` (RFC 9101) and the `request_uri` of a pushed authorization request (RFC 9126 Section 4). `verifyAuthorizationEndpointRequest` verifies the `redirect_uri`, the `response_type`, the signature of the request object and that the client is the one that pushed the request.

An error that may be sent to the client with a redirect is an `Oauth2AuthorizationEndpointError`. Any other error must be shown to the user (RFC 6749 Section 4.1.2.1).
