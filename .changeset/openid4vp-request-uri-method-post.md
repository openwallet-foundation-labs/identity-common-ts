---
'@openid4vc/openid4vp': minor
---

`resolveOpenid4vpAuthorizationRequest` sends `wallet.metadata` and `wallet.expectedNonce` in the body of the POST request to the `request_uri` as the `wallet_metadata` and `wallet_nonce` parameters of OpenID4VP 1.0 Section 5.10, when `request_uri_method` is `post`. Before, it sent one form parameter per metadata field and never sent the nonce, so every request object was rejected if `wallet.expectedNonce` was set. `request_object_signing_alg_values_supported` is no longer sent for the `redirect_uri` client identifier prefix.

The `wallet_nonce` of the request must match `wallet.expectedNonce`, also for a request without `request_uri`. A `wallet_nonce` in a request is no longer rejected if `wallet.expectedNonce` is not set.

`wallet.expectedNonce` gives no replay protection if the request object is fetched with GET: the verifier does not receive the nonce then, so it is no longer checked. `request_uri_method` is not signed, so anyone who relays the request can remove it or set it to `get`. A wallet that requires replay protection must compare `authorizationRequestPayload.wallet_nonce` of the result with its nonce itself.

**Breaking:** `createOpenid4vpAuthorizationRequest` and `validateOpenid4vpAuthorizationRequestPayload` reject the `request_uri_method` values `GET` and `POST`. Pass `get` or `post`, which are case-sensitive (Section 5.1). `createOpenid4vpAuthorizationRequest` still does not add `request_uri_method` to the authorization request it returns when `jar.requestUri` is used, only to the request object, so a verifier has to add it to the link itself. A verifier that handles the POST request must read the metadata from the JSON object in the `wallet_metadata` form parameter, and include the `wallet_nonce` it receives in the request object.
