---
'dcql': minor
---

`DcqlSdJwtVcCredential` and `DcqlSdJwtVcPresentation` take an optional `aka_vcts`, the other types of an SD-JWT VC (SD-JWT VC draft -28 Section 2.2.2.2). `DcqlQuery.query` and `DcqlPresentationResult.fromDcqlPresentation` match the `vct_values` of a credential query with the `vct` or one of the `aka_vcts`, and a `vct_mismatch` issue has the `aka_vcts` in its `context`. A caller can add types it resolved itself, such as the types the type metadata of the `vct` extends (OpenID4VP 1.0 Appendix B.3.5).
