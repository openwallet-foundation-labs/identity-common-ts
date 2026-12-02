---
'@openid4vc/oauth2': patch
'@openid4vc/openid4vci': patch
---

`fetchAuthorizationServerMetadata` and `fetchCredentialIssuerMetadata` try the next well-known URL again when the request to the first one fails, e.g. because a CORS policy blocks it. They threw since every error of a fetch is an `IdentityError`.
