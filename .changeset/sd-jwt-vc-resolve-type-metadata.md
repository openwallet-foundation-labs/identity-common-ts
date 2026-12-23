---
'@sd-jwt/sd-jwt-vc': patch
---

The new `SdJwtVcInstance.resolveTypeMetadata` resolves the type metadata of a `vct` (and optionally with its `vct#integrity)` and `extends` chain, as `getVct` does after it verified the SD-JWT VC. Callers that have only a `vct`, such as a verifier resolving the chain of a requested `vct`, can resolve its type metadata again. It fetches the `vct`, so pass only a `vct` from a source you trust. For the `vct` of an SD-JWT VC, use `getVct`.
