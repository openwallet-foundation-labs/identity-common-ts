---
'@owf/eudi-registration-certificate': patch
---

`checkOverAsking` compares a credential query with a `format` the `dcql` library does not implement, such as `mso_mdoc_zk`, with the registered credentials like any other, instead of only reporting an `unsupported` issue for the query.
