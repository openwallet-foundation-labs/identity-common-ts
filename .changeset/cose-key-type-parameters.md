---
"@owf/cose": minor
---

A `CoseKey` is validated against the parameters of its key type (RFC 9052 Section 7.1), which are in `EcKeyParameter`, `OkpKeyParameter`, `OctKeyParameter` and `AkpKeyParameter`. For a key type without its own parameters, such as a text `kty`, only the common parameters are validated.

**Breaking:** `CoseKeyParameter` only has the common parameters. Use `EcKeyParameter.Curve`, `X`, `Y` and `D` instead of `CoseKeyParameter.CurveOrK`, `X`, `Y` and `D`, and `OctKeyParameter.K` for the `k` of a symmetric key. A key with a curve of another key type (RFC 9053 Section 7.1), or with a parameter of another type, throws a `CoseValidationError`. So does an EC2 key with an `x` or `y`, or an OKP key with an `x` or `d`, that is not as long as its curve requires (RFC 9053 Section 7.1.1, RFC 8032 Section 5, RFC 7748 Section 6). `CoseKey.fromJwk` throws a `CoseValidationError` for an `x`, `y`, `d` or `k` that is not a base64url string or is empty, where it dropped the parameter, or threw an `IdentityCommonError` for a string that is not base64url. `curve`, `x`, `y` and `d` are `undefined` for a key type that does not have them.
