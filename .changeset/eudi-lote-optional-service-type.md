---
"@owf/eudi-lote": patch
---

`validateLoteProfile` accepts services without `ServiceTypeIdentifier`. ETSI TS 119 602 V1.1.1 clause 6.6.0 makes it optional (NOTE 2), and the profile annexes (Tables D.3 to H.3) only restrict its value when it is present. The profiles rejected such lists before.

A service may only leave it out when the other services of the list are of one type: NOTE 2 says that its absence means all services of the list are of the same type.
