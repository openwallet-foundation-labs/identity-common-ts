---
"@openid4vc/openid4vci": minor
---

The `uri` of the `logo` and `background_image` objects in the `display` of `CredentialIssuerMetadata` and its credential configurations is required, as in OpenID4VCI 1.0 Section 12.2.4. An image without a `uri` is removed when metadata is parsed or created, so metadata of issuers that omit it is still accepted. The `url` of the issuer `logo` in draft 11 metadata is now also available as `uri`.

**Breaking:** `uri` is required in the types, so pass it for every image in the metadata of your issuer, or leave out the image. Images with only a `url` in metadata of draft 13 and later are removed, so read `logo.uri` instead of `logo.url`.
