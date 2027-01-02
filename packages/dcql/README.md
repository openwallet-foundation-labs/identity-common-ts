# dcql

[![npm version](https://img.shields.io/npm/v/dcql)](https://npmjs.com/package/dcql)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

A TypeScript implementation of the Digital Credentials Query Language (DCQL, pronounced [ˈdakl̩]) - a JSON-encoded query language for requesting and validating Verifiable Presentations.

This package was previously developed in the [dcql-ts](https://github.com/openwallet-foundation-labs/dcql-ts) repository. It is versioned separately from the other packages in this repository.

## Overview

DCQL enables Verifiers to request Verifiable Presentations that match specific queries. The library provides functionality to:

- Create and validate DCQL queries
- Match queries against Verifiable Credentials
- Validate presentation results
- Handle various credential formats including mso_mdoc, dc+sd-jwt and w3c vc's.
- Create and parse DCQL queries from OID4VP Draft 22 up to version 1.0.

## Features

- **Query Construction**: Build structured DCQL queries with type safety
- **Validation**: Comprehensive query validation and parsing
- **Credential Matching**: Match credentials against query requirements
- **Result Processing**: Process and validate presentation results
- **Type Safety**: Full TypeScript support with detailed type definitions
- **Format Support**: Support for multiple credential formats

## Installation

```bash
# Using npm
npm install dcql

# Using pnpm
pnpm add dcql

# Using yarn
yarn add dcql
```

## Usage

### Quick Start

```typescript
import { DcqlQuery, type DcqlCredential } from 'dcql'

const credentials = [
  {
    credential_format: 'mso_mdoc',
    doctype: 'org.iso.7367.1.mVRC',
    cryptographic_holder_binding: true,
    namespaces: {
      'org.iso.7367.1': {
        vehicle_holder: 'John Doe',
      },
      'org.iso.18013.5.1': {
        first_name: 'John',
      },
    },
    authority: {
      type: 'aki',
      values: ['21cbb5a0-9d1e-46dc-b8aa-0e85036af442'],
    },
  },
] satisfies DcqlCredential[]

// Create a DCQL query
const query = {
  credentials: [
    {
      id: 'my_credential',
      format: 'mso_mdoc',
      meta: { doctype_value: 'org.iso.7367.1.mVRC' },
      claims: [
        {
          path: ['org.iso.7367.1', 'vehicle_holder'],
          intent_to_retain: true,
        },
        {
          path: ['org.iso.18013.5.1', 'first_name'],
        },
      ],
    },
  ],
} satisfies DcqlQuery.Input

// Parse the query, which also checks that its ids are unique and its credential and claim sets refer to them
const parsedQuery = DcqlQuery.parse(query)

// Execute the query against credentials
const queryResult = DcqlQuery.query(parsedQuery, credentials)
```

### Credential Formats

The formats `mso_mdoc`, `dc+sd-jwt`, `vc+sd-jwt`, `jwt_vc_json` and `ldp_vc` are supported. `DcqlQuery.parse` also accepts a credential query with another `format`, such as `mso_mdoc_zk`, as `credential_sets` can offer an alternative to it. It keeps the `meta` and `claims` of that query, but no credential or presentation matches it: its result has an `unsupported` issue, and `DcqlPresentation.parse` with the `dcqlQuery` rejects a presentation for it.

`DcqlCredentialQuery.isSupportedFormat` tells the two apart, and narrows the type of the credential query so its `format` tells the type of its `meta` and `claims`:

```ts
import { DcqlCredentialQuery } from 'dcql'

for (const credentialQuery of parsedQuery.credentials) {
  if (!DcqlCredentialQuery.isSupportedFormat(credentialQuery)) continue
  if (credentialQuery.format === 'mso_mdoc') console.log(credentialQuery.meta?.doctype_value)
}
```

### Query Result Structure

The query result provides detailed information about the match:

```typescript
// Execute the query against credentials
const queryResult = DcqlQuery.query(parsedQuery, credentials)

// Check if query can be satisfied
console.log(queryResult.can_be_satisfied)

// Access matched credentials
console.log(queryResult.credential_matches)

// The result of a specific credential query
const credentialMatch = queryResult.credential_matches.credential_query_id
console.log(credentialMatch.success) // True if the query is fulfillable
```

### SD-JWT VC types

The `vct_values` of a credential query match the `vct` of an SD-JWT VC or one of its `aka_vcts`. Give as `aka_vcts` the values of its `aka_vcts` claim (SD-JWT VC draft -28 Section 2.2.2.2), the types its `vct` extends when the wallet or verifier resolved that chain from the type metadata (OpenID4VP 1.0 Appendix B.3.5), or both. A credential without an `aka_vcts` claim can still have `aka_vcts`.

### Issues

`DcqlQuery.parse` throws a `DcqlError` when the input is not a DCQL query. Its `issues` are `ValidationIssue`s of `@owf/identity-common`, with the `path` into the query. The failed claims, claim sets, meta and trusted authorities of a result carry their `issues` the same way, with the `path` into the credential and a code of `DCQL_VALIDATION_CODES`, such as `claims_path_not_found` or `doctype_mismatch`. A mismatch has the `expected` and the `actual` value as `context`.

```ts
try {
  DcqlQuery.parse(input)
} catch (error) {
  if (error instanceof DcqlError) console.log(error.issues)
}
```

### Validating Presentations

Validate presentation results against queries:

```ts
const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(
  {
    my_credential: [
      {
        credential_format: 'mso_mdoc',
        doctype: 'org.iso.7367.1.mVRC',
        namespaces: {
          'org.iso.7367.1': { vehicle_holder: 'Martin Auer' },
          'org.iso.18013.5.1': { first_name: 'Martin Auer' },
        },
        cryptographic_holder_binding: true,
      },
    ],
  },
  { dcqlQuery: parsedQuery }
)
```

A verifier can check the `vp_token` of a response against the query before it verifies the presentations. With the `dcqlQuery`, `DcqlPresentation.parse` throws a `DcqlError` with an issue for each rule of OpenID4VP 1.0 that the `vp_token` breaks:

- a key that is not the id of a credential query (`unknown_credential_query_id`, Section 8.1)
- more than one presentation for a credential query without `multiple` (`multiple_presentations_not_allowed`, Section 8.1)
- a presentation for a credential query with a `format` that is not supported (`unsupported`)
- a presentation that is not the JSON type of its format, a string or for `ldp_vc` an object (`invalid_type`, Section 8.1 and Appendix B)
- a required credential query without a presentation (`missing_value`), or, with `credential_sets`, a required credential set without an option that has a presentation for each of its credential queries (`unsatisfied_credential_set`, Section 6.4.2)

`DcqlPresentationResult.fromDcqlPresentation` also rejects the first two, and reports whether the verified presentations satisfy the query. `DcqlPresentationResult.validate` throws the issues of a result that does not. Where the query offers a choice, one issue has the issues of each option as `branches` in its `context`: `unsatisfied_credential_set` for the options of a credential set, `unsatisfied_claim_sets` for claim sets and `unsatisfied_trusted_authorities` for trusted authorities. A choice with one option has the issues of that option instead.

```ts
const presentations = DcqlPresentation.parse(vpToken, { dcqlQuery: parsedQuery })
```

#### Array indices in claims paths

A claims path can select an array element by its index, e.g. `['nationalities', 1]` (OpenID4VP 1.0 Section 7.1.1). A holder can leave array elements undisclosed, for example in an SD-JWT, and these are removed from the presentation, so the elements after them move to a lower index. A wallet asked for `['nationalities', 1]` discloses only that element, which is then the first one. `DcqlPresentationResult.fromDcqlPresentation` therefore accepts an element at the index or at a lower one, never at a higher one.

A verifier that knows which elements were not disclosed, e.g. from the array digests of an SD-JWT, can keep their positions by giving them as `DcqlNotDisclosed`. Only the element at the index is then checked:

```ts
import { DcqlNotDisclosed } from 'dcql'

const presentation = {
  credential_format: 'dc+sd-jwt',
  vct: 'urn:example:pid',
  claims: { vct: 'urn:example:pid', nationalities: [DcqlNotDisclosed, 'DE'] },
  cryptographic_holder_binding: true,
}
```

When the arrays of the presentations keep the positions of the credential, also those without `DcqlNotDisclosed`, such as an array of which every element was disclosed, pass `strictArrayIndices`. Only the element at the index is then checked in every array:

```ts
const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(presentations, {
  dcqlQuery: parsedQuery,
  strictArrayIndices: true,
})
```

Don't pass it for presentations whose undisclosed array elements were removed: a wallet asked for `['nationalities', 1]` discloses only that element, which is then at index 0, so the strict check would reject a valid presentation.

`DcqlQuery.query`, which matches credentials before they are presented, always checks the element at the index.

#### Trusted authorities

By default, a presentation for a credential query with `trusted_authorities` (OpenID4VP 1.0 Section 6.1.1) has to have an `authority` that matches one of them. A verifier that checks this itself, for example because it resolves an ETSI Trusted List only after the presentation matched the rest of the query, can pass `disableTrustedAuthoritiesMatch`:

```ts
const presentationQueryResult = DcqlPresentationResult.fromDcqlPresentation(presentations, {
  dcqlQuery: parsedQuery,
  disableTrustedAuthoritiesMatch: true,
})
```

**The verifier then has to check itself that each presentation matches one of the `trusted_authorities` of its credential query.** `can_be_satisfied` and `DcqlPresentationResult.validate` do not cover them, and an `authority` of a presentation is ignored. The `trusted_authorities` result of a presentation is `{ success: true }` without a `valid_trusted_authority`, the same as for a query without `trusted_authorities`, so `success` does not mean that an authority matched. All other checks still apply.

`DcqlQuery.query`, which a wallet uses to find matching credentials, always matches the `trusted_authorities`.

## Dependencies

- [zod](https://www.npmjs.com/package/zod)
- [@owf/identity-common](https://www.npmjs.com/package/@owf/identity-common)

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).

## Credits

This library was initially created by [Martin Auer](https://github.com/auer-martin) for [Animo](https://github.com/animo) as part of the [SPRIN-D EUDI Wallet Prototypes Funke](https://www.sprind.org/en/impulses/challenges/eudi-wallet-prototypes).
