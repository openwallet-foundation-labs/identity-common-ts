# @sd-jwt/core

[![npm version](https://img.shields.io/npm/v/@sd-jwt/core)](https://npmjs.com/package/@sd-jwt/core)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

Core library for [Selective Disclosure for JWTs (SD-JWT) — RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html).

This package provides types, utilities, encoding/decoding, presentation, and the main `SdJwtInstance` class — everything needed to issue, present, and verify SD-JWTs. For [SD-JWT-based Verifiable Credentials](https://datatracker.ietf.org/doc/draft-ietf-oauth-sd-jwt-vc/), use [`@sd-jwt/sd-jwt-vc`](../sd-jwt-vc), which is built on top of this package.

## Installation

```bash
# Using npm
npm install @sd-jwt/core

# Using pnpm
pnpm add @sd-jwt/core

# Using yarn
yarn add @sd-jwt/core
```

## Quick Start

```typescript
import { digest, ES256, generateSalt } from '@owf/crypto'
import type { Jwk, SignJwsCallback, VerifyJwsCallback } from '@owf/jose'
import { SdJwtInstance } from '@sd-jwt/core'

// Bring your own crypto. The callbacks sign and verify the exact bytes the library computed, and
// report the public key they used, so the key can be checked against the algorithm and against `cnf`.
const { privateKey, publicKey } = await ES256.generateKeyPair()
const publicJwk = publicKey as Jwk
const sign = await ES256.getSigner(privateKey)
const verify = await ES256.getVerifier(publicKey)

const signJws: SignJwsCallback = async (_signer, { signingInput }) => ({
  signature: await sign(signingInput),
  signerJwk: publicJwk,
})

// Resolve the key from `signer` (a jwk, x5c chain, did, ...) and decide whether it is trusted
const verifyJws: VerifyJwsCallback = async (_signer, { signingInput, signature }) =>
  (await verify(signingInput, signature)) ? { verified: true, signerJwk: publicJwk } : { verified: false }

const sdjwt = new SdJwtInstance({
  signJws,
  verifyJws,
  signAlg: ES256.alg,
  hasher: digest,
  hashAlg: 'sha-256',
  saltGenerator: generateSalt,
})

// Issue
const credential = await sdjwt.issue(
  { firstname: 'John', lastname: 'Doe', ssn: '123-45-6789' },
  { _sd: ['firstname', 'lastname', 'ssn'] }
)

// Present (disclose only firstname)
const presentation = await sdjwt.present(credential, { firstname: true })

// Verify
const { payload } = await sdjwt.verify(presentation)
console.log(payload) // { firstname: 'John', ... }
```

The signer of the issuer-signed JWT is established from its header — `jwk`, `x5c`, `trust_chain`, or a
`kid` — and a DID in `kid` has to be the DID in `iss`, also when `iss` is selectively disclosed.

The key binding JWT is signed with `keyBinding.signJws` and verified with `keyBinding.verifyJws`, which
default to the `signJws` and `verifyJws` of the instance. It is verified against the key the `cnf` claim of the SD-JWT names:

- `cnf.jwk`: the key the callback verified with has to be that key.
- `cnf.jkt`: the callback resolves the key, which the SD-JWT does not carry, and the key it verified
  with has to have that RFC 7638 SHA-256 thumbprint.
- `cnf.kid`: the callback gets a `custom` signer with that `kid`, and is the one that binds the key to it.

An SD-JWT whose `cnf` names the key in none of these ways is rejected when key binding is verified.

### Typed from schemas

An SD-JWT payload exists in two forms: as it is signed, with digests in place of the selectively
disclosable claims, and as its claims once the disclosures are processed. The payload as it is signed is
always validated with the standard `zSdJwtPayload`, so a malformed `_sd` is rejected. The claims are
validated with `decodedPayloadSchema` — before `issue` packs them, and after `verify` discloses them —
and what `issue` takes and `verify` returns is typed from it:

```typescript
import { zSdJwtDecodedPayload } from '@sd-jwt/core'
import z from 'zod'

const zEmployeeClaims = z.object({ ...zSdJwtDecodedPayload.shape, employee_id: z.string() }).loose()

const employees = new SdJwtInstance({ signJws, verifyJws, signAlg: ES256.alg, hasher: digest, saltGenerator: generateSalt, decodedPayloadSchema: zEmployeeClaims })

const credential = await employees.issue({ employee_id: 'E-42' }, { _sd: ['employee_id'] })
const { payload } = await employees.verify(presentation)
payload.employee_id // string
```

A claim that is required by `decodedPayloadSchema` can be selectively disclosable: it has to be issued,
and a presentation that does not disclose it is rejected. `issue` packs the claims the schema returns,
so a schema can fill in a default, but `issue` rejects a schema that would remove a claim: use `.loose()`
so that the claims it does not describe are kept. `requiredClaimKeys` and the `cnf` the key binding JWT
is verified against are taken from the claims as they were disclosed, not as the schema returns them.

The header is validated with `headerSchema`, and `zSdJwtHeader` is always applied as well. `Jwt`,
`KbJwt` and `SdJwt` take a `headerSchema` and a `payloadSchema` for the JWT itself, and are typed from
them.

## Errors

Every error is an `SdJwtError`, which extends `IdentityError` from `@owf/identity-common`. The codes of its issues say what failed, and their path says where: a claim at its own path, e.g. `['exp']`, the Key Binding JWT below `kbJwt`, e.g. `['kbJwt', 'nonce']`, and a disclosure below `['disclosures', index]`. An error of `@owf/jose` is reported with its issues, and the `JoseError` as `cause`.

| Code | When | Context |
| --- | --- | --- |
| `invalid_format`, `invalid_typ`, … | the issuer-signed JWT, the Key Binding JWT or a disclosure does not decode or validate | see `@owf/jose` |
| `invalid_signature`, `key_not_found`, `invalid_value` at `alg` | a signature does not verify, or the signer can't be established | see `@owf/jose` |
| `expired`, `not_yet_valid` | a time claim, or the age of the JWT, does not verify | `expiredAt` or `validFrom`, with `now`, `skewSeconds` and `maxAgeSeconds` |
| `claim_missing`, `claim_value_mismatch` | a claim is missing or not the expected value, such as `iss`, `vct`, `nonce`, `sd_hash`, or a key of `requiredClaimKeys` | `expected`, `actual` for a mismatch |
| `duplicate_digest` | a digest is in the SD-JWT more than once (RFC 9901 Section 7.1, step 4) | `digest` |
| `unreferenced_disclosure` | no digest references a disclosure (RFC 9901 Section 7.1, step 5) | `digest` |
| `not_allowed` | a reserved claim name, or a disclosed claim that already exists (RFC 9901 Section 7.1, step 3.c) | |
| `invalid_argument` | an option or callback is missing or can't be used, e.g. no `hasher` | `argument` |

`SdJwtError.code` is the code `safeVerify` reports for the error, such as `JWT_EXPIRED` or `KEY_BINDING_SIGNATURE_INVALID`. It is derived from the issues. A callback can set it with the `verificationErrorCode` option.

## Examples

Runnable examples are available in [`examples/sd-jwt/core`](../../examples/sd-jwt/core). Run them from the repository root:

```bash
pnpm tsx examples/sd-jwt/core/basic.ts
```

See the [SD-JWT examples overview](../../examples/sd-jwt/README.md) for the full list.

## Security

- [x] [Mandatory Signing of the Issuer-signed JWT](https://www.rfc-editor.org/rfc/rfc9901.html#name-mandatory-signing-of-the-is)
- [x] [Manipulation of Disclosures](https://www.rfc-editor.org/rfc/rfc9901.html#name-manipulation-of-disclosures)
- [x] [Entropy of the salt](https://www.rfc-editor.org/rfc/rfc9901.html#name-entropy-of-the-salt)
- [x] [Minimum length of the salt](https://www.rfc-editor.org/rfc/rfc9901.html#name-minimum-length-of-the-salt)
- [x] [Choice of a Hash Algorithm](https://www.rfc-editor.org/rfc/rfc9901.html#name-choice-of-a-hash-algorithm)
- [x] [Key Binding](https://www.rfc-editor.org/rfc/rfc9901.html#name-key-binding)
- [x] [Blinding Claim Names](https://www.rfc-editor.org/rfc/rfc9901.html#name-blinding-claim-names)
- [x] [Selectively-Disclosable Validity Claims](https://www.rfc-editor.org/rfc/rfc9901.html#name-selectively-disclosable-val)
- [x] [Issuer Signature Key Distribution and Rotation](https://www.rfc-editor.org/rfc/rfc9901.html#name-issuer-signature-key-distri)
- [x] [Forwarding Credentials](https://www.rfc-editor.org/rfc/rfc9901.html#name-forwarding-credentials)
- [x] [Integrity of Presentation](https://www.rfc-editor.org/rfc/rfc9901.html#name-integrity-of-presentation)
- [x] [Explicit Typing](https://www.rfc-editor.org/rfc/rfc9901.html#name-explicit-typing)
- [x] [Duplicate Digest Rejection (Section 7.1 step 4)](https://www.rfc-editor.org/rfc/rfc9901.html#section-7.1)
- [x] [Unreferenced Disclosure Rejection (Section 7.1 step 5)](https://www.rfc-editor.org/rfc/rfc9901.html#section-7.1)
- [x] [Claim Name Collision Detection (Section 7.1 step 3c.ii.3)](https://www.rfc-editor.org/rfc/rfc9901.html#section-7.1)

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=20)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

A global `TextEncoder` and `TextDecoder` must be available. See the [React Native notes](../identity-common/README.md#react-native) if you need a polyfill.

Cryptographic operations (signing, verification, hashing, salt generation) are provided as callbacks. [`@owf/crypto`](https://github.com/openwallet-foundation-labs/identity-common-ts/tree/main/packages/crypto) provides Web Crypto based implementations.

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
