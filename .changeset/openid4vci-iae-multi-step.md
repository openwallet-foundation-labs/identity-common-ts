---
"@openid4vc/openid4vci": minor
"@openid4vc/oauth2": minor
---

Support interactive authorization with multiple steps (OpenID4VCI 1.1, "Follow-up Request" and "Redirect to Web").

- `Openid4vciClient.retrieveAuthorizationCodeUsingInteractiveAuthorization` returns the next authorization flow when the authorization server requires another interaction, instead of throwing. It accepts `pkce`, and sends its code verifier in the request after a web redirect.
- `initiateAuthorization` also returns `pkce` for the `InteractiveAuthorizationOpenid4vp` flow. It was missing, although its code verifier is needed for the token request.
- `parseAuthorizationResponseRedirectUrl` and `parseAndVerifyAuthorizationResponseRedirectUrl` accept a redirect with an `auth_session` instead of a `code`.
- `@openid4vc/oauth2` exports `verifyPkce`, with which an authorization server verifies the `code_verifier` of a follow-up request.

**Breaking:** `retrieveAuthorizationCodeUsingInteractiveAuthorization` requires the `clientId`, and its result only has an `authorizationCode` if `authorizationFlow` is `undefined`. The result of `parseAuthorizationResponseRedirectUrl` and `parseAndVerifyAuthorizationResponseRedirectUrl` can have neither an `error` nor a `code`: check for `code` before you use it, and continue with the `auth_session` otherwise.
