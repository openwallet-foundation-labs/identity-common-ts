---
"@openid4vc/openid4vci": patch
---

`Openid4vciClient` can use the authorization code flow for a credential offer without `grants`, or with an empty `grants` object, when the metadata of the authorization server supports the `authorization_code` grant, as in OpenID4VCI 1.0 Section 4.1.1. It threw that the offer does not include the grant. An offer with only other grants is still rejected.
