# @openid4vc/openid4vp

[![npm version](https://img.shields.io/npm/v/@openid4vc/openid4vp)](https://npmjs.com/package/@openid4vc/openid4vp)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

An implementation of the [OpenID for Verifiable Presentations](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) specification:

- Signed, multi-signed and unsigned requests
- Support for response mode `direct_post`, `direct_post.jwt`, `dc_api` and `dc_api.jwt`
- No out of the box support for Presentation Exchange or DCQL, this needs to be provided using e.g. [`dcql`](https://github.com/openwallet-foundation-labs/identity-common-ts/tree/main/packages/dcql) or [PEX](https://github.com/Sphereon-Opensource/PEX)
- Transaction Data
- V1.0 with backward compatibility until Draft 18
- Support for JWT Secured Authorization Request (JAR)
- Support for JWT Secure Authorization Response Mode (JARM)

This package was previously developed in the [oid4vc-ts](https://github.com/openwallet-foundation-labs/oid4vc-ts) repository. The `@openid4vc/*` packages are versioned together, separately from the other packages in this repository.

## Installation

```bash
# Using npm
npm install @openid4vc/openid4vp

# Using pnpm
pnpm add @openid4vc/openid4vp

# Using yarn
yarn add @openid4vc/openid4vp
```

## Usage

```ts
import { Openid4vpClient, Openid4vpVerifier } from '@openid4vc/openid4vp'
```

`Openid4vpClient` and `Openid4vpVerifier` take an `allowedSkewInSeconds`, the clock skew for the `exp`, `nbf` and `iat` checks of the JWTs they verify, 30 seconds by default. A method that takes `allowedSkewInSeconds` itself overrides it.

### Trust in signers

The `verifyJws` callback verifies each signature and decides whether its signer is trusted. A JWT that carries its key as `jwk` or `x5c` in its header only proves that it was signed with that key, so the callback checks the key or certificate against what the wallet or verifier trusts.

For a request with the `verifier_attestation` client identifier prefix (OpenID4VP 1.0 Section 5.9.3), the wallet verifies the Verifier Attestation JWT with `verifyVerifierAttestation`, and the request object with the key in its `cnf` claim. The callback decides whether it trusts the issuer of the attestation. Recognize the attestation with `isJwtTyp` of `@owf/identity-common`, as the `typ` is accepted in any casing and with the `application/` prefix:

```ts
import { isJwtTyp } from '@owf/identity-common'

const verifyJws: VerifyJwsCallback = async (signer, context) => {
  if (isJwtTyp(context.protectedHeader.typ, 'verifier-attestation+jwt') && !isTrustedAttestationIssuer(signer)) {
    return { verified: false }
  }
  return verifyWithWebCrypto(signer, context)
}
```

A signed JARM response (`direct_post.jwt`) can carry its key as `jwk` or `x5c` too. Its `issuer` in the result of `verifyJarmAuthorizationResponse` is only as trusted as the callback makes it.

### Multi-signed requests

Over the Digital Credentials API, one request can be signed for several client identifiers, so that wallets of different
trust frameworks can authenticate the verifier (OpenID4VP 1.0 Appendix A.3.2.2). The `client_id`, the `verifier_info` and
the parameters of a client identifier prefix are in the protected header of each signature. All other parameters,
including `client_metadata`, are in the payload that the signatures share.

```ts
const { authorizationRequest, authorizationRequestPayload } =
  await verifier.createOpenid4vpMultiSignedAuthorizationRequest({
    authorizationRequestPayload: {
      response_type: 'vp_token',
      response_mode: 'dc_api',
      expected_origins: ['https://verifier.example.com'],
      nonce,
      dcql_query,
      client_metadata,
    },
    signatures: [
      {
        protectedHeader: { client_id: 'x509_san_dns:verifier.example.com', verifier_info },
        signer: { method: 'x5c', alg: 'ES256', x5c },
      },
      {
        protectedHeader: { client_id: 'decentralized_identifier:did:web:verifier.example.com' },
        signer: { method: 'did', alg: 'ES256', didUrl: 'did:web:verifier.example.com#key-1' },
      },
    ],
    expiresInSeconds: 300,
  })

const request = { protocol: 'openid4vp-v1-multisigned', data: authorizationRequest }
```

Pass the `authorizationRequestPayload` and the `origin` to `parseOpenid4vpAuthorizationResponse`.

The wallet passes the `data` to `resolveOpenid4vpAuthorizationRequest`, like any other request. It tries the signatures
in their order, and uses the first one that `verifyJws` verifies, so return `{ verified: false }` for a signer of a trust
framework that the wallet doesn't support. Signatures with a client identifier prefix that is not in
`wallet.metadata.client_id_prefixes_supported` are skipped, if it is set. The `client` and `authorizationRequestPayload` of
the result only have the parameters of the signature that was used.

### HAIP

`validateHaipAuthorizationRequest` checks the result of `resolveOpenid4vpAuthorizationRequest` against the
requirements of the [High Assurance Interoperability Profile 1.0](https://openid.net/specs/openid4vc-high-assurance-interoperability-profile-1_0-final.html)
on the request, including its client metadata, and returns every deviation. The other functions don't require HAIP.

```ts
const request = await client.resolveOpenid4vpAuthorizationRequest(options)
const { valid, issues } = validateHaipAuthorizationRequest(request)
```

It does not check the certificates in `x5c`: HAIP requires that the signing certificate is not self-signed and that the
trust anchor is not included, which the `verifyJws` callback has to check.

`validateHaipClientMetadata` only checks the client metadata of a verifier.

## Dependencies

- [@openid4vc/oauth2](https://www.npmjs.com/package/@openid4vc/oauth2)
- [@openid4vc/utils](https://www.npmjs.com/package/@openid4vc/utils)
- [@owf/identity-common](https://www.npmjs.com/package/@owf/identity-common)
- [@owf/jose](https://www.npmjs.com/package/@owf/jose)
- [zod](https://www.npmjs.com/package/zod)

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

The environment must provide an implementation of `URL` and `URLSearchParams`. Platform-specific functionality such as hashing, generating random bytes and signing is provided through callbacks. If no global `fetch` is available in your environment, it also needs to be provided through the callbacks. The `fetch` callback gets what is requested as its third argument, an `Openid4vcFetchType` such as `{ type: 'accessTokenRequest' }`, and every response is read within the `fetchLimits` of the callbacks, 10 MiB per response by default (see `FetchLimits` of `@owf/identity-common`).

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).

## Credits

This library was initially created by [Animo](https://animo.id) as part of the [SPRIN-D EUDI Wallet Prototypes Funke](https://www.sprind.org/en/impulses/challenges/eudi-wallet-prototypes).
