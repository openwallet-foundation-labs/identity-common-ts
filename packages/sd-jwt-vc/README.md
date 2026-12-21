# @sd-jwt/sd-jwt-vc

[![npm version](https://img.shields.io/npm/v/@sd-jwt/sd-jwt-vc)](https://npmjs.com/package/@sd-jwt/sd-jwt-vc)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

Implementation of [SD-JWT-based Verifiable Credentials (SD-JWT VC) — draft-ietf-oauth-sd-jwt-vc-15](https://www.ietf.org/archive/id/draft-ietf-oauth-sd-jwt-vc-15.html), built on top of [`@sd-jwt/core`](../sd-jwt-core) ([RFC 9901](https://www.rfc-editor.org/rfc/rfc9901.html)).

## Installation

```bash
# Using npm
npm install @sd-jwt/sd-jwt-vc

# Using pnpm
pnpm add @sd-jwt/sd-jwt-vc

# Using yarn
yarn add @sd-jwt/sd-jwt-vc
```

## Usage

Here's a basic example of how to use this library:

```typescript
import { digest, ES256, generateSalt } from '@owf/crypto';
import type { Jwk, SignJwsCallback, VerifyJwsCallback } from '@owf/jose';
import type { DisclosureFrame } from '@sd-jwt/core';
import { SdJwtVcInstance } from '@sd-jwt/sd-jwt-vc';

// Bring your own crypto. The callbacks sign and verify the exact bytes the library computed, and
// report the public key they used. The library builds the JWS from the signature they return.
const { privateKey, publicKey } = await ES256.generateKeyPair();
const publicJwk = publicKey as Jwk;
const sign = await ES256.getSigner(privateKey);
const verify = await ES256.getVerifier(publicKey);

const signJws: SignJwsCallback = async (_signer, { signingInput }) => ({
  signature: await sign(signingInput),
  signerJwk: publicJwk,
});

// Resolve the key from `signer` (a jwk, x5c chain, did, ...) and decide whether it is trusted
const verifyJws: VerifyJwsCallback = async (_signer, { signingInput, signature }) =>
  (await verify(signingInput, signature)) ? { verified: true, signerJwk: publicJwk } : { verified: false };

const sdjwt = new SdJwtVcInstance({
  signJws,
  signAlg: 'ES256',
  verifyJws, // also verifies the Status List Token, unless `status.verifyJws` is provided
  hasher: digest,
  saltGenerator: generateSalt,
});

// identifier of the issuer
const iss = 'University';

// issuance time
const iat = Math.floor(Date.now() / 1000); // current time in seconds

//unique identifier of the schema
const vct = 'University-Degree';

// Issuer defines the claims object with the user's information
const claims = {
  firstname: 'John',
  lastname: 'Doe',
  ssn: '123-45-6789',
  id: '1234',
};

// Issuer defines the disclosure frame to specify which claims can be disclosed/undisclosed
const disclosureFrame: DisclosureFrame<typeof claims> = {
  _sd: ['firstname', 'lastname', 'ssn'],
};

// Issuer issues a signed JWT credential with the specified claims and disclosure frame
// returns an encoded JWT
const credential = await sdjwt.issue(
  { iss, iat, vct, ...claims },
  disclosureFrame,
);

// Holder may validate the credential from the issuer
const valid = await sdjwt.validate(credential);

// Holder defines the presentation frame to specify which claims should be presented
// The list of presented claims must be a subset of the disclosed claims
const presentationFrame = { firstname: true, ssn: true };

// Holder creates a presentation using the issued credential and the presentation frame
// returns an encoded SD JWT.
const presentation = await sdjwt.present(credential, presentationFrame);

// Verifier can verify the presentation using the Issuer's public key
// returns the header, the disclosed payload and the signer, with the key it was verified with
const { payload, header, signer } = await sdjwt.verify(presentation);
```

### Key binding

Key binding requires the key of the holder in the `cnf` claim of the credential. The key binding JWT is signed with `keyBinding.signJws` (defaults to `signJws`) and verified with `keyBinding.verifyJws` (defaults to `verifyJws`), which must report the key in `cnf`.

```typescript
const credential = await sdjwt.issue({ iss, iat, vct, cnf: { jwk: holderPublicJwk }, ...claims }, disclosureFrame);

const presentation = await sdjwt.present(credential, presentationFrame, {
  kb: {
    payload: { iat, aud: 'https://verifier.example.com', nonce: '1234' },
    signer: { method: 'jwk', alg: 'ES256', publicJwk: holderPublicJwk },
  },
});

const { kb } = await sdjwt.verify(presentation, { keyBinding: { nonce: '1234' } });
```

### Typed credentials

Pass a `decodedPayloadSchema` to validate and type the claims of a specific credential type: before they are issued, and once they are disclosed. A claim the schema requires can still be selectively disclosable; a presentation that does not disclose it is rejected.

The schema does not decide what the rules of an SD-JWT VC check. The payload as it is signed is always validated with `zSdJwtVcPayload`, so `vct` is in the clear, and a presentation that discloses `iss`, `nbf`, `exp`, `cnf`, `vct`, `vct#integrity`, `aka_vcts` or `status` is rejected. The status and the type metadata are looked up with the claims as `zSdJwtVcDecodedPayload` validates them, so a schema that does not describe `status` or `vct#integrity` does not turn those checks off. Compose the schema on `zSdJwtVcDecodedPayload` and make it `.loose()`, as below: the payload `verify` returns is what the schema returns, so a schema that is not loose returns only the claims it describes.

```typescript
import { zSdJwtVcDecodedPayload } from '@sd-jwt/sd-jwt-vc';
import z from 'zod';

const zPidClaims = z.object({ ...zSdJwtVcDecodedPayload.shape, vct: z.literal('urn:eudi:pid:1'), given_name: z.string() }).loose();
const pid = new SdJwtVcInstance({ ...config, decodedPayloadSchema: zPidClaims });

const { payload } = await pid.verify(presentation); // payload.vct: 'urn:eudi:pid:1', payload.given_name: string
```

### Status

When a credential has a `status.status_list` claim, `verify` fetches the Status List Token from its `uri` with `status.fetchStatusList` (by default with `fetch`), verifies it and checks the status of the credential at `idx` with `status.checkStatusValue`, which by default only accepts `0` (valid). A credential whose status is not valid is rejected with the error of `@owf/token-status-list`: a `StatusListError` with a `status_not_valid` issue with `{ idx, status }`, which `safeVerify` reports as `STATUS_INVALID`. A custom `status.checkStatusValue` can throw an `SdJwtError` with `verificationErrorCode: 'STATUS_INVALID'` for the same code. A Status List Token that does not verify is rejected with a `StatusListError` with the codes of its issues, e.g. `expired` with `expiredAt` for an expired Status List Token, and the error of `@owf/jose` as `cause`. A Status List Token that can't be fetched is rejected with an `SdJwtError` with `fetch_failed` issues, `details` `{ uri, issues }` and the fetch error as `cause`, which `safeVerify` reports as `STATUS_LIST_FETCH_FAILED`. Pass `status: { disableValidation: true }` to `verify` to skip the check.

Type metadata that can't be fetched, doesn't match its integrity or doesn't validate is rejected with an `SdJwtError` with its issues below `typeMetadata`, e.g. `fetch_failed` with the `url` or `integrity_mismatch`.

The Status List Token is verified with `status.verifyJws`, which defaults to `verifyJws`, at the `currentDate` and with the `skewSeconds` the credential is verified with. Like any JWT `@owf/jose` verifies, its signer is established from its header (`x5c`, `trust_chain`, a DID `kid`, `jwk`, or else a `custom` signer with its `kid`), and a header that identifies the signer in more than one way is rejected. The `status` options narrow that for every Status List Token the instance verifies:

```typescript
const sdjwt = new SdJwtVcInstance({
  ...config,
  status: {
    verifyJws: verifyStatusJws, // validates the x5c certificate chain of the Status List Token
    allowedSignerMethods: ['x5c'],
    allowedAlgorithms: ['ES256'],
  },
});
```

They take `allowedSignerMethods`, `allowMultipleSignerMethods` and `allowedAlgorithms`, or a `signer` to verify every Status List Token against, whatever its header says. `verify` and `safeVerify` take these in their `status` options too, over those of the instance, for what is only known when verifying, such as the `signer` of the status list issuer. Note that `status.verifyJws` decides whether the signer of the Status List Token is trusted: it is not tied to the issuer of the credential.

## Examples

Runnable examples are available in [`examples/sd-jwt/sd-jwt-vc`](../../examples/sd-jwt/sd-jwt-vc). Run them from the repository root:

```bash
pnpm tsx examples/sd-jwt/sd-jwt-vc/basic.ts
```

See the [SD-JWT examples overview](../../examples/sd-jwt/README.md) for the full list.

## Dependencies

- [@sd-jwt/core](https://www.npmjs.com/package/@sd-jwt/core)
- [@owf/jose](https://www.npmjs.com/package/@owf/jose)
- [@owf/token-status-list](https://www.npmjs.com/package/@owf/token-status-list)
- [zod](https://www.npmjs.com/package/zod)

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
