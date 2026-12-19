# @owf/bitstring-status-list

[![npm version](https://img.shields.io/npm/v/@owf/bitstring-status-list)](https://npmjs.com/package/@owf/bitstring-status-list)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

[W3C Bitstring Status List v1.0](https://www.w3.org/TR/vc-bitstring-status-list/) for [Identity Common TypeScript](https://github.com/openwallet-foundation-labs/identity-common-ts): create and read status lists, and validate the status of a credential in one.

The package works on the JSON of the `credentialStatus` entry and of the status list credential. Securing, dereferencing and verifying the status list credential is up to the caller, as is deciding whether to trust its issuer.

## Installation

```bash
# Using npm
npm install @owf/bitstring-status-list

# Using pnpm
pnpm add @owf/bitstring-status-list

# Using yarn
yarn add @owf/bitstring-status-list
```

## Usage

### Validate the status of a credential

`validateBitstringStatusListEntry` runs the Validate Algorithm (section 3.2) on a `BitstringStatusListEntry` from the `credentialStatus` of a credential, and on the status list credential that its `statusListCredential` URL dereferences to. Verify the proofs of the status list credential first.

```typescript
import { validateBitstringStatusListEntry } from '@owf/bitstring-status-list'

const { status, purpose, valid, message } = validateBitstringStatusListEntry({
  credentialStatus: credential.credentialStatus,
  statusListCredential, // fetched from credentialStatus.statusListCredential, with its proofs verified
})

if (purpose === 'revocation' && !valid) {
  // the credential is revoked
}
```

`valid` is whether the status is 0. What another status means depends on the purpose: for `revocation` the credential is revoked, for `suspension` it is suspended, and for `refresh` an updated credential is available. For the purpose `message`, `message` is the message of the status, from the `statusMessage` of the entry.

A credential can have more than one entry in its `credentialStatus`, each of which is validated on its own.

### Create and publish a status list

```typescript
import { BitstringStatusList } from '@owf/bitstring-status-list'

// 131,072 entries of 1 bit, all 0
const statusList = BitstringStatusList.create()

// Revoke the credential with statusListIndex "94567"
statusList.setStatus(94567, 1)

const credentialSubject = {
  id: 'https://example.com/status/3#list',
  type: 'BitstringStatusList',
  statusPurpose: 'revocation',
  encodedList: statusList.toEncodedList(),
}
```

Put the `credentialSubject` in a credential with the type `BitstringStatusListCredential`, and secure it as the credentials it gives the status of. Pick the `statusListIndex` of each credential at random (section 2.1).

A status of more than 1 bit, e.g. for the purpose `message`, takes a `statusSize`:

```typescript
const statusList = BitstringStatusList.create({ numberOfEntries: 131_072, statusSize: 2 })
statusList.setStatus(42, 0b10)
```

### Read a status list

```typescript
import { BitstringStatusList } from '@owf/bitstring-status-list'

const statusList = BitstringStatusList.fromEncodedList(credentialSubject.encodedList, { statusSize: 1 })
statusList.getStatus(94567) // 1
statusList.numberOfEntries // 131072
```

Expanding the `encodedList` stops with an error once the bitstring is larger than `maxDecompressedBytes`, 16 MiB by default, because a small `encodedList` can expand to a bitstring large enough to exhaust the memory of whoever reads it.

### Parse an entry or a status list credential

The zod schemas `zBitstringStatusListEntry`, `zBitstringStatusListCredentialSubject` and `zBitstringStatusListCredential` check what sections 2.1 and 2.2 require, and keep the other members of the value.

## What is checked

- The entry: its `type`, a `statusListIndex` that is an integer of 0 or more as a base 10 string, URLs for `statusListCredential`, `id` and `statusReference`, an `id` that is not the URL of the status list, and a `statusSize` that is an integer greater than 0. A `statusMessage` must be present when `statusSize` is greater than 1, and must have one element for each status, each with a `status` of `statusSize` bits in hexadecimal prefixed with `0x` and a `message`.
- The status list credential: a `type` that includes `BitstringStatusListCredential`, and a single `credentialSubject` with the type `BitstringStatusList`, one or more `statusPurpose` values, an `encodedList` and an optional `ttl` of 0 or more.
- The `encodedList`: multibase base64url without padding, of GZIP data (RFC 1952) and nothing after it.
- The Validate Algorithm: the `statusPurpose` of the entry is one of the status list, the list has at least `minimumNumberOfEntries` entries of `statusSize` bits (131,072 by default), and the `statusListIndex` is an index of the list.

A status is read with index 0 at the left-most bit of the bitstring (section 7.1), and a status of more than 1 bit from left to right, so its first bit is its most significant bit.

## Errors

The errors of this package extend `IdentityError` from `@owf/identity-common`:

- `BitstringStatusListValidationError`: the status of the credential can't be read. It extends the `ValidationError` of `@owf/identity-common`, and has the `issues` of the validation, whose codes stand for the errors of the specification:

  | Code | Error of the specification |
  | ---- | -------------------------- |
  | A schema code, e.g. `missing_value` or `invalid_value` | `MALFORMED_VALUE_ERROR` |
  | `invalid_encoded_list` | `MALFORMED_VALUE_ERROR` |
  | `status_purpose_mismatch` | `STATUS_VERIFICATION_ERROR` |
  | `status_list_too_short` | `STATUS_LIST_LENGTH_ERROR` |
  | `index_out_of_range` | `RANGE_ERROR` |

- `BitstringStatusListError`: the calling code asked for something that can't be done, such as an index that is not one of the list, a status that doesn't fit in `statusSize`, or a list smaller than 16KB.

## Platform support

This library works in:

- Node.js (>=20)
- Browsers with ES2020 support
- React Native

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
