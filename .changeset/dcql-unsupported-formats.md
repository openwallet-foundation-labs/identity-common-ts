---
'dcql': major
---

`DcqlQuery.parse` accepts a credential query with a `format` the library does not implement, such as `mso_mdoc_zk`, instead of rejecting the whole query with an `unsupported` issue. No credential matches it, so `DcqlQuery.query` can satisfy the query with another option of its `credential_sets` (OpenID4VP 1.0 Section 6.4.2), and its `failed_credentials` have the `unsupported` issue in `meta`. The members that do not depend on the format are validated, and `meta` and `claims` are kept. A presentation for it is not valid: `DcqlPresentation.parse` with the `dcqlQuery` reports an `unsupported` issue, and `DcqlPresentationResult.fromDcqlPresentation` does not match it.

**Breaking:** the `format` of a `DcqlCredentialQuery` can be any string, so comparing it no longer narrows the type of `meta` and `claims` to those of one format. Check `DcqlCredentialQuery.isSupportedFormat(credentialQuery)` first, which narrows to the new type `DcqlCredentialQuery.SupportedFormat`. Code that relied on `DcqlQuery.parse` to reject other formats can use it too.
