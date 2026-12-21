---
'@openid4vc/oauth2': patch
---

A `code_verifier` that does not match the `code_challenge` no longer puts the `code_verifier` or the code challenge derived from it in the `error_description` of the `invalid_grant` response.
