---
"@owf/eudi-lote": patch
---

Document that `LoteProfile.EuEaaProvidersList`, `zEuEaaProvidersList` and `LOTE_TYPES.EuEaaProvidersList` are not defined by ETSI TS 119 602 V1.1.1, which registers no EAA providers list (Annex C.2). The profile keeps its identifiers, which are this library's own, so EAA lists published with other identifiers don't match it.
