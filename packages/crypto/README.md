# @owf/crypto

[![npm version](https://img.shields.io/npm/v/@owf/crypto)](https://npmjs.com/package/@owf/crypto)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

Cryptographic utilities using the Web Crypto API and `@noble/hashes`. Platform-agnostic.

## Features

- **Salt generation** via `crypto.getRandomValues`
- **Hashing** via Web Crypto `subtle.digest` and `@noble/hashes` (SHA-256/384/512)
- **ECDSA key generation** (ES256, ES384, ES512)
- **Signing and verification** via Web Crypto `subtle`
- **AES block encryption** via Web Crypto `subtle`, for FF1 in `@owf/token-status-list`

## Installation

```bash
# Using npm
npm install @owf/crypto

# Using pnpm
pnpm add @owf/crypto

# Using yarn
yarn add @owf/crypto
```

## Usage

```typescript
import { generateSalt, digest, ES256, sha256, hasher, getAesBlockEncrypter } from '@owf/crypto'

// Generate a random hex salt
const salt = generateSalt(16)

// Hash with Web Crypto (async)
const hash = await digest('hello', 'sha-256')

// Hash with @noble/hashes (sync)
const hash2 = sha256('hello')

// Flexible hasher supporting multiple algorithms
const hash3 = hasher('hello', 'sha-512')

// ES256 key generation, signing, and verification
const { publicKey, privateKey } = await ES256.generateKeyPair()
const signer = await ES256.getSigner(privateKey)
const verifier = await ES256.getVerifier(publicKey)
const signature = await signer('data to sign')
const isValid = await verifier('data to sign', signature)

// Encrypt single 16-byte blocks with AES (AES-ECB without padding)
const encryptBlock = await getAesBlockEncrypter(aesKey) // raw key bytes, or an AES-CBC CryptoKey with the encrypt usage
const ciphertext = await encryptBlock(block)
```

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

The Web Crypto based functions need a global `crypto` with `subtle` and `getRandomValues`. The hash functions of `@noble/hashes` don't.

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
