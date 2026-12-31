# @openid4vc/openid4vp

[![npm version](https://img.shields.io/npm/v/@openid4vc/openid4vp)](https://npmjs.com/package/@openid4vc/openid4vp)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

An implementation of the [OpenID for Verifiable Presentations](https://openid.net/specs/openid-4-verifiable-presentations-1_0.html) specification:

- Signed and unsigned requests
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

### Request based on the wallet metadata

With the `request_uri_method` `post`, the wallet sends its metadata and a nonce to the `request_uri` before it gets the
request object (OpenID4VP 1.0 Section 5.10). First create the authorization request with the `request_uri_method`:

```ts
const { authorizationRequest, jar } = await verifier.createOpenid4vpAuthorizationRequest({
  authorizationRequestPayload,
  jar: { jwtSigner, expiresInSeconds: 300, requestUri, requestUriMethod: 'post' },
})
```

A wallet that does not support `post` fetches `jar.authorizationRequestJwt` with GET. When the wallet sends a POST
request, create the request object again with what it sent:

```ts
const wallet = verifier.parseRequestUriPostRequest({ requestUriPostRequest: request.body })

const { jar } = await verifier.createOpenid4vpAuthorizationRequest({
  authorizationRequestPayload,
  jar: { jwtSigner, expiresInSeconds: 300, requestUri },
  wallet,
})
// Respond with jar.authorizationRequestJwt and the content type application/oauth-authz-req+jwt
```

This library:

- parses and validates the form parameters
- adds the nonce of the wallet to the request object as `wallet_nonce`
- throws an `Oauth2ServerErrorResponseError` with the `status` and `errorResponse` to respond with, if the wallet
  supports none of the credential formats, response encryption algorithms or the signing algorithm of the request

Your verifier:

- serves the `request_uri` for GET and POST, decodes the form body, and finds the session of the request
- keeps the `client_id` of the authorization request, which can't change anymore
- chooses between the options it has. `matchWalletMetadata` returns what both sides support, for example to choose the
  signer or the credential formats to query:

  ```ts
  const { vpFormats, responseEncryptionEncs, requestObjectSigningAlgs } = verifier.matchWalletMetadata({
    walletMetadata: wallet.metadata ?? {},
    clientMetadata,
    responseMode: 'direct_post.jwt',
    requestObjectSigningAlgs: ['ES256', 'ES384'],
  })
  ```

- encrypts the request object with `jar.jweEncryptor` if the wallet sent keys for it in `wallet.metadata.jwks`

List every `enc` value the verifier supports in `encrypted_response_enc_values_supported`, and the wallet chooses one it
supports. ISO/IEC 18013-7 requires `A256GCM`, and HAIP 1.0 Section 5 requires verifiers to list both `A128GCM` and
`A256GCM`. Without the parameter, only `A128GCM` is supported (OpenID4VP 1.0 Section 5.1). There is no need to reduce the
list to `responseEncryptionEncs`, which is meant for `authorization_encrypted_response_enc` of older drafts, a single
value.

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
