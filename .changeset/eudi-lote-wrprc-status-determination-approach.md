---
'@owf/eudi-lote': patch
---

`validateLoteProfile` in compat mode accepts a WRPRC Providers List with the `StatusDeterminationApproach` `http://uri.etsi.org/19602/WRPRCProvidersList/StatusDetn/EU`, which the EC WRPRC Providers Lists use. ETSI TS 119 602 Table G.1 spells it `WRPRCrovidersList`. Strict mode still requires that spelling, and compat mode accepts both.
