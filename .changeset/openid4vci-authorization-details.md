---
'@openid4vc/oauth2': patch
'@openid4vc/openid4vci': patch
---

OpenID4VCI issuers can use `parseOpenid4vciAuthorizationDetails` and `getCredentialConfigurationsForAuthorizationDetails` to validate and resolve `openid_credential` authorization details. OAuth2 now exposes `Oauth2ErrorCodes.InvalidAuthorizationDetails` (`invalid_authorization_details`) and the `authorization_details_types_supported` authorization-server metadata field. Access-token responses reject an authorization detail without a nonempty `type`.
