---
"@owf/jose": patch
---

`calculateJwkThumbprint` computes the thumbprint of an AKP key, such as an ML-DSA key, over `alg`, `kty` and `pub` (RFC 9964 Section 6), where it threw a `JoseValidationError`. `isJwkInSet` finds AKP keys, where it skipped them.
