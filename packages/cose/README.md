# @owf/cose

[![npm version](https://img.shields.io/npm/v/@owf/cose)](https://npmjs.com/package/@owf/cose)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

COSE and CWT for [Identity Common TypeScript](https://github.com/openwallet-foundation-labs/identity-common-ts): COSE_Sign1, COSE_Mac0 and COSE_Key ([RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html)), CBOR Web Tokens ([RFC 8392](https://www.rfc-editor.org/rfc/rfc8392.html)), and the typed CBOR structures they are made of. Every structure is validated against a zod schema when it is decoded.

## Installation

```bash
# Using npm
npm install @owf/cose

# Using pnpm
pnpm add @owf/cose

# Using yarn
yarn add @owf/cose
```

## Usage

### Provide the cryptography

The package computes the bytes to sign, and the callbacks of a `Sign1Context` sign and verify them. A signature is the raw one of COSE, so `r || s` for ECDSA (RFC 9053 section 2.1). This context only supports ES256 with a P-256 key:

```typescript
import type { Sign1Context } from '@owf/cose'

const algorithm = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' }

const sign1Context: Sign1Context = {
  sign: async ({ toBeSigned, key }) => {
    const privateKey = await crypto.subtle.importKey('jwk', key.jwk, algorithm, false, ['sign'])
    return new Uint8Array(await crypto.subtle.sign(algorithm, privateKey, new Uint8Array(toBeSigned)))
  },
  verify: async ({ toBeVerified, signature, key }) => {
    const { d, key_ops, ...publicJwk } = key.jwk
    const publicKey = await crypto.subtle.importKey('jwk', publicJwk, algorithm, false, ['verify'])
    return crypto.subtle.verify(algorithm, publicKey, new Uint8Array(signature), new Uint8Array(toBeVerified))
  },
}
```

### Issue and verify a CWT

```typescript
import { CoseKey, Cwt, CwtPayload, RegisteredCwtHeaderClaimKey, SignatureAlgorithm } from '@owf/cose'

const cwt = Cwt.create({
  protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256]]),
  payload: CwtPayload.create({
    issuer: 'https://issuer.example',
    audience: 'https://verifier.example',
    issuedAt: new Date(),
    expirationTime: new Date(Date.now() + 60 * 60 * 1000),
    // Claims that are not registered, by their label
    additionalClaims: new Map([['nickname', 'lamp']]),
  }),
})
const token = await cwt.signAndEncode(
  { signingKey: CoseKey.fromJwk(privateJwk), algorithm: SignatureAlgorithm.ES256 },
  sign1Context
)

const decoded = Cwt.fromToken(token, { payload: CwtPayload })
await decoded.verify(
  {
    key: CoseKey.fromJwk(publicJwk),
    expectedIssuer: 'https://issuer.example',
    expectedAudience: 'https://verifier.example',
  },
  { sign1: sign1Context }
)
decoded.payload.issuer // 'https://issuer.example'
decoded.payload.getClaim('nickname') // 'lamp'
```

The `alg` in the protected headers and the `algorithm` to sign with are both needed: signing doesn't add the header.

`Cwt.fromToken` only decodes. `verify` checks the signature, then `exp`, `nbf` and `iat` with a clock skew of 30 seconds unless `skewSeconds` says otherwise. An `expected*` option rejects a token that does not carry the claim at all, and `requiredClaims` lists claims that have to be present. Whether the key is trusted is up to the caller.

A CWT can also be a COSE_Mac0. Create it with `authenticateAndEncode` and a `Mac0Context`, and pass that context as `mac0` to `verify`. A CWT in a structure whose context is not given is rejected.

### Define a CWT type

A CWT type is made of the structures of its claims set and headers. Extend `CwtPayload`, `ProtectedHeaders` or `UnprotectedHeaders` with `extendCwtPayloadClaims` and `extendCoseHeaderClaims` to validate and type them, and pass the classes to `Cwt.fromToken`. `StatusListCwt` of [`@owf/token-status-list`](../token-status-list) and `RegistrationCertificateCwt` of [`@owf/eudi-registration-certificate`](../eudi-registration-certificate) are examples.

### Sign any payload

`Sign1` signs bytes that are not a CWT. With `payload: null` the payload is detached, and is passed to `sign` and `verifySignature` as `detachedPayload`:

```typescript
import { CoseKey, RegisteredCwtHeaderClaimKey, Sign1, SignatureAlgorithm } from '@owf/cose'

const sign1 = Sign1.create({
  protectedHeaders: new Map([[RegisteredCwtHeaderClaimKey.Algorithm, SignatureAlgorithm.ES256]]),
  payload: new TextEncoder().encode('hello'),
})
const signed = await sign1.sign(
  { signingKey: CoseKey.fromJwk(privateJwk), algorithm: SignatureAlgorithm.ES256 },
  sign1Context
)
const encoded = signed.encode()

const isValid = await Sign1.decode(encoded).verifySignature({ key: CoseKey.fromJwk(publicJwk) }, sign1Context)
```

`Mac0` is the same for a COSE_Mac0, with a `Mac0Context`. `x5chain` and `certificate` of a `Sign1` return the certificates of the header (RFC 9360), which are not validated.

### Keys

`CoseKey.fromJwk` converts a JWK to a COSE_Key, and the `jwk` of a `CoseKey` converts it back. `encode` and `CoseKey.decode` convert it to and from CBOR.

### CBOR

`cborEncode` and `cborDecode` encode and decode a value. `CborStructure` is the base class of a structure with a schema, `typedMap` a schema of a map with typed keys, and `DataItem` a CBOR data item embedded as bytes (tag 24), which keeps the bytes it was decoded from.

## Errors

Every error is a `CoseError`, which extends `IdentityError` of [`@owf/identity-common`](../identity-common#errors). The code of its issues says what failed, e.g. `invalid_format` for bytes that are not CBOR, `invalid_signature` for a signature or tag that does not verify, `expired` for an `exp` in the past, or `invalid_argument` for an option that can't be used.

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

Signing, verification and MACs are provided as callbacks.

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
