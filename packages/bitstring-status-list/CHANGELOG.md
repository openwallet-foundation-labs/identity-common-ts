# @owf/bitstring-status-list

## 0.13.0

### Patch Changes

- 5744905: New package for W3C Bitstring Status List v1.0.
  
  - `verifyBitstringStatusListEntry` runs the Validate Algorithm (section 3.2) on a `BitstringStatusListEntry`: it fetches the status list credential from its `statusListCredential` URL, has the `verifyStatusListCredential` callback verify it, checks its `validFrom` and `validUntil`, and returns the `status`, the `purpose`, whether it is `valid`, for the purpose `message` the `message`, and the `issuer` and `ttl` of the list. Its issue codes stand for the errors of the specification, e.g. `fetch_failed` for a STATUS_RETRIEVAL_ERROR and `status_list_too_short` for a STATUS_LIST_LENGTH_ERROR.
  - `validateBitstringStatusListEntry` does the same with a status list credential the caller fetched and verified, without the `issuer` and `ttl`.
  - `BitstringStatusList` creates a status list, reads one from its `encodedList`, and gets and sets the status of an entry of `statusSize` bits. Expanding an `encodedList` stops at 16 MiB by default.
  - `zBitstringStatusListEntry`, `zBitstringStatusListCredentialSubject` and `zBitstringStatusListCredential` check what sections 2.1 and 2.2 require.
- Updated dependencies [962d500]
- Updated dependencies [f9ae252]
- Updated dependencies [fa3aefb]
- Updated dependencies [5744905]
  - @owf/identity-common@0.13.0
