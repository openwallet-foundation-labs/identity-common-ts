---
'@owf/eudi-lote': patch
---

`validateLoteProfile` accepts a `SchemeTypeCommunityRules` that gives the profile's URI once per language, as ETSI TS 119 602 clause 6.1.4 allows. It used to require exactly one element, so it rejected the German PID and Wallet Providers lists, which give the URI in English and German. Every element must still have the profile's URI.
