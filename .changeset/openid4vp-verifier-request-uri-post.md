---
'@openid4vc/openid4vp': patch
---

A verifier can create the request object based on what the wallet sends in the POST request to the `request_uri` (OpenID4VP 1.0 Section 5.10):

- `parseRequestUriPostRequest` parses `wallet_metadata` and `wallet_nonce`. Pass the result as `wallet` to `createOpenid4vpAuthorizationRequest`.
- `createOpenid4vpAuthorizationRequest` adds `wallet.nonce` to the request as `wallet_nonce`, and rejects a request that doesn't match `wallet.metadata`, which it ignored before. `jar.requestUriMethod` adds the `request_uri_method` to the authorization request, and `jar.jweEncryptor` encrypts the request object.
- `matchWalletMetadata` returns the credential formats, response encryption algorithms and request object signing algorithms that both the wallet and the verifier support, and throws if they have none in common.

`zWalletMetadata` keeps the `jwks` of the wallet, and accepts any value in `client_id_prefixes_supported` and `client_id_schemes_supported`, as profiles can define others (Section 10.1). Their type in `WalletMetadata` is now `string[]`.
