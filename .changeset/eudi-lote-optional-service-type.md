---
"@owf/eudi-lote": patch
---

`validateLoteProfile` accepts services without `ServiceTypeIdentifier`. ETSI TS 119 602 V1.1.1 clause 6.6.0 makes it optional (NOTE 2), and the profile annexes (Tables D.3 to H.3) only restrict its value when it is present. The profiles rejected such lists before.
