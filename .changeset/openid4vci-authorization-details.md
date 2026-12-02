---
'@openid4vc/oauth2': patch
'@openid4vc/openid4vci': patch
---

`parseOpenid4vciAuthorizationDetails` and `getCredentialConfigurationsForAuthorizationDetails` now validate and resolve `openid_credential` authorization details for OpenID4VCI issuers. Authorization-server metadata now exposes `authorization_details_types_supported`, and access-token responses validate the RFC 9396 authorization-detail type.
