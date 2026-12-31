---
'@openid4vc/openid4vci': minor
---

`Openid4vciClient.retrieveCredentials` accepts an optional `credentialIdentifier`. For an OpenID4VCI 1.0 or draft 15 issuer, the credential request then carries `credential_identifier` instead of `credential_configuration_id`, as the specification requires when the token response granted `credential_identifiers` in its `authorization_details`. The `credentialConfigurationId` is still checked against the issuer metadata. For an issuer below draft 15 passing a `credentialIdentifier` throws an `Openid4vciError`.
