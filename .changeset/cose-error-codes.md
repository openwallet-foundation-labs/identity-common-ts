---
'@owf/cose': minor
'@owf/token-status-list': minor
'@owf/mdoc': minor
'@owf/eudi-registration-certificate': minor
---

**Breaking:** `CoseValidationError`, the subclasses of `CoseError` and the CBOR errors are removed. Every error of `@owf/cose` is a `CoseError`, for COSE and CBOR alike, and the code of its issue says what failed. A `CoseError` no longer defaults its message to the name of its class.

| Removed | Catch a `CoseError` with |
| --- | --- |
| `CoseValidationError` | the code of the header, payload or key that does not validate, e.g. `invalid_type`. It is no longer a `ValidationError` of `@owf/identity-common` |
| `CborError` | any code, as `CoseError` is the error of CBOR too |
| `CborDecodeError` | `invalid_format` with the `format` `cbor` |
| `CborEncodeError` | `invalid_argument` |
| `CoseInvalidSignatureError` | `invalid_signature` at `['signature']` or `['tag']` |
| `CoseInvalidAlgorithmError` | `unsupported` at `['protectedHeaders', 1]` for an `alg` that is not a signature or MAC algorithm or has no JWA name. `invalid_argument` for an `algorithm` in the options or key that can't be used. `invalid_value` at `['key', 1]`, `['key', -1]` or `['key', 3]` for a key type, curve or AKP key `alg` the algorithm does not allow |
| `CosePayloadMustBeDefinedError` | `invalid_argument` with the `argument` `detachedPayload` |
| `CosePayloadInvalidStructureError` | `invalid_format` with the `format` `COSE_Sign1 or COSE_Mac0`, or `invalid_argument` for a CWT created with both a signature and a tag |
| `CoseXNotDefinedError`, `CoseYNotDefinedError`, `CoseDNotDefinedError`, `CoseKNotDefinedError` | `missing_value` at the key parameter, e.g. `[-2]` for `x` |
| `CoseInvalidValueForKtyError` | `missing_value` at `['kty']` of the JWK |
| `CoseInvalidKtyForRawError`, `CoseKeyTypeNotSupportedForPrivateKeyExtractionError` | `unsupported` at `[1]`, the key type |
| `CoseCertificateNotFoundError` | `key_not_found` |
| `CoseX5ChainNotBoundError` | an issue at `['protectedHeaders', 34]`, the `x5t`: `missing_value` without one, `invalid_type` for one that is not a COSE_CertHash, `unsupported` for a hash algorithm other than SHA-256 and `invalid_value` for one that does not match the leaf |
| `CwtDetachedPayloadError` | `unsupported` at `['payload']` |
| `CwtPayloadDecodeError` | the issues of the payload below `payload`, e.g. `['payload', 2]`, or `invalid_format` at `['payload']` |
| `CwtNotSignedError` | `missing_value` |
| `CwtMissingVerifyContextError` | `invalid_argument` with the `argument` `ctx.sign1` or `ctx.mac0` |
| `CoseUnsupportedMacError`, `CosePayloadMustBeNullError`, `CoseInvalidTypeForKeyError`, `CoseEphemeralMacKeyIsRequiredError` | were not thrown |

A `detachedPayload` next to an embedded payload, a Sign1 or Mac0 encoded without its signature or tag, a `DataItem` without data or buffer and a `CborStructure` without an encoding schema throw a `CoseError` with `invalid_argument` instead of an `Error`. `cborDecode` lets the `CoseError` of a tagged structure it decodes through, so a tagged COSE_Sign1 that is not valid has the issues of its schema instead of `invalid_format`.

`@owf/token-status-list`: `StatusListCwt.verify` throws a `StatusListError` with an `invalid_signature` issue for a signature or tag that does not verify, with the `CoseError` as `cause`.

`@owf/mdoc`: the `mobileSecurityObject` of an `IssuerAuth` without payload throws `MdlParseError`.

`@owf/eudi-registration-certificate`: `decodeRegistrationCertificateCwt` and `verifyRegistrationCertificate` no longer report every CWT that does not decode as `invalid_format` with the `format` `CWT`. They report the issues of the `CoseError`: `invalid_format` with the `format` `cbor` or `COSE_Sign1 or COSE_Mac0`, `unsupported` at `['payload']` for a detached payload, and the issues of a payload that does not validate below `payload`.
