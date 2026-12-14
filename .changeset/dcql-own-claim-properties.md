---
'dcql': patch
---

A claims path only selects the own properties of a credential's claims (OpenID4VP 1.0 Section 7.1.1). A key inherited from `Object.prototype`, such as `constructor`, `toString` or `__proto__`, was resolved as a claim that is present, both in `DcqlQuery.query` and in `DcqlPresentationResult.fromDcqlPresentation`. A claim named `__proto__` is now also checked against the `values` of its claims query.
