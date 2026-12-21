---
'@openid4vc/oauth2': patch
'@openid4vc/openid4vci': patch
---

OAuth2 authorization, authorization challenge, pushed authorization and access token requests now parse the RFC 9396 `authorization_details` parameter, as a JSON array or the JSON-encoded string of a form-encoded request, and reject it when it is not an array of authorization details with a nonempty `type` and string `locations`. `zAuthorizationDetail` and `zAuthorizationDetails` are exported, as are `Oauth2ErrorCodes.InvalidAuthorizationDetails` (`invalid_authorization_details`) and the `authorization_details_types_supported` authorization-server metadata field. Access-token responses reject an authorization detail without a nonempty `type`.

OpenID4VCI issuers can pass the parsed `authorization_details` to `parseOpenid4vciAuthorizationDetails` to validate the `openid_credential` authorization details of OpenID4VCI 1.0 Section 5.1.1, and to `getCredentialConfigurationsForAuthorizationDetails` to resolve their credential configurations. When the Credential Issuer metadata contains `authorization_servers`, each detail must have `locations` with the Credential Issuer Identifier.
