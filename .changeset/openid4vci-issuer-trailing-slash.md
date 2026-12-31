---
"@openid4vc/openid4vci": patch
---

`fetchCredentialIssuerMetadata` and `resolveIssuerMetadata` keep the trailing slash of a credential issuer such as `https://issuer.example/tenant/` in the well-known URL, as in OpenID4VCI 1.0 Section 12.2.2. It was removed, so the metadata of issuers that only publish it at the URL with the slash was not found. The URL without the slash is still tried after it, also when the URL with the slash returns an error response or a page that is not metadata, e.g. a 403 or an HTML page. Metadata at the URL with the slash that does not validate, or names another credential issuer, is an error. An error response or metadata that does not validate at the URL without the slash is thrown. If no URL works, the first error is thrown.
