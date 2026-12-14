---
'@openid4vc/oauth2': patch
---

`verifyResourceRequest` only gives the reason in the `error_description` for the client when `@owf/jose` rejects the access token, e.g. as expired. For any other failure, e.g. a JWKS of the authorization server that cannot be fetched or does not validate, the description is `Invalid access token`. The reason stays in the `cause` of the error.
