---
"@owf/cose": patch
---

Support AKP keys with ML-DSA (RFC 9964) and brainpool EC2 keys.

- `KeyType.Akp`, and `SignatureAlgorithm['ML-DSA-44']`, `['ML-DSA-65']` and `['ML-DSA-87']`, which `Sign1` only accepts with an AKP key of the same `alg`. `CoseKey` has the parameters `pub` and `priv`, and `CoseKey.fromJwk` and `CoseKey.jwk` convert them. An AKP key without a supported `alg`, or with a missing or invalid `pub` or `priv`, throws a `CoseValidationError`; before, `CoseKey.fromJwk` returned a key without its `pub`.
- `Curve.BrainpoolP256r1`, `BrainpoolP320r1`, `BrainpoolP384r1` and `BrainpoolP512r1`, accepted with `ES256`, `ES384` and `ES512`, and `SignatureAlgorithm.ESB256`, `ESB320`, `ESB384` and `ESB512` (RFC 9864 Section 2.1), each only with its own curve. JOSE has no names for these curves, so `CoseKey.jwk` throws a `CoseError` for them.
- `CoseKey.fromJwk` and `CoseKey.jwk` convert the curve `X448` (RFC 8037).
