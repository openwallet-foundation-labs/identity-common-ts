# @owf/identity-common

[![npm version](https://img.shields.io/npm/v/@owf/identity-common)](https://npmjs.com/package/@owf/identity-common)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

The base package of the [Identity Common TypeScript](https://github.com/openwallet-foundation-labs/identity-common-ts) project, providing common types and utilities for identity applications.

## Installation

```bash
# Using npm
npm install @owf/identity-common

# Using pnpm
pnpm add @owf/identity-common

# Using yarn
yarn add @owf/identity-common
```

## Usage

```typescript
import { base64url, dateToSeconds, decodeJwt, secondsToDate, stringToBytes } from '@owf/identity-common'

const encoded = base64url.encode(stringToBytes('hello')) // 'aGVsbG8'
const bytes = base64url.decode(encoded)

const iat = dateToSeconds(new Date()) // NumericDate, in seconds
const issuedAt = secondsToDate(iat)

// Decodes only. Verify a JWT with `@owf/jose`
const { header, payload, signature } = decodeJwt(jwt)
```

## API Reference

### Errors

An `IdentityError` lists what went wrong in `issues`. A value that doesn't validate throws the validation error of its package, e.g. `RegistrationCertificateValidationError`. These extend `ValidationError`, so `instanceof ValidationError` catches them from any package. `findIssue` finds an issue by its code, or one of a list of codes, and with a path only at exactly that path. Without a code, it finds any issue at the path:

```typescript
import { JoseError } from '@owf/jose'

if (error instanceof JoseError) {
  const expired = error.findIssue('expired')
  if (expired) console.log(expired.context.expiredAt)

  const signature = error.findIssue(['invalid_signature', 'key_not_found'])
  const kid = error.findIssue('claim_value_mismatch', ['kid'])
}
```

An issue has these fields:

| Field | Value |
| --- | --- |
| `code` | what went wrong, see [Codes](#codes) |
| `severity` | `error`, `warning` or `info` |
| `path` | where in the value, e.g. `['header', 'alg']`, or `[]` for the value as a whole |
| `message` | a description for people. Branch on `code`, not on the message |
| `context` | details, typed by the code, e.g. `{ expiredAt }` for `expired` |
| `requirement` | the requirement of the specification that failed, e.g. `GEN-6.6.1-05`, when there is one |

#### Codes

The packages use the same code for the same failure. The codes come in two constants:

- `SCHEMA_VALIDATION_CODES`: the first seven rows, for what a schema rejects. Any package that parses with a schema can return them.
- `VALIDATION_CODES`: the other rows, for checks that several packages share, such as signatures and validity periods. A package only uses the ones it needs, e.g. the LoTE validator of `@owf/eudi-lote` uses none of them.

A package adds codes for the checks of its own specification, e.g. `LOTE_VALIDATION_CODES` of `@owf/eudi-lote`.

| Code | When | Context |
| --- | --- | --- |
| `missing_value` | a required value is absent | `expected`, e.g. `string` |
| `not_allowed` | a value is present that must not be | |
| `invalid_type` | a value has the wrong type | `expected`, e.g. `string` or `int` |
| `invalid_value` | a value is not one of the allowed ones, or matches none of the forms of a union | `allowed`, when the schema lists them, and `branches`, the issues of each form of a union |
| `invalid_format` | a string does not have the format, e.g. base64url | `format`, e.g. `url` |
| `too_small`, `too_big` | a number, length or number of items is out of range | `minimum` or `maximum`, `inclusive`, `origin` |
| `unrecognized_keys` | an object or map has members the schema does not allow | `keys`, as in the value |
| `unsupported` | the value uses a feature or algorithm the package doesn't implement | `supported`, when there is a list of them |
| `invalid_argument` | the caller passed something the function can't use, a bug in the calling code | `argument`, the option or callback |
| `fetch_failed` | an external resource the check needs, e.g. a status list, could not be fetched | `type`, `url`, `failure`, and `status` for an error response |
| `unavailable` | a check could not get what it needs otherwise, e.g. a callback threw | `uri`, when it is about one |
| `invalid_signature` | a signature or MAC doesn't verify | `alg` |
| `key_not_found` | the value doesn't identify exactly one key to verify it with | `kid` |
| `untrusted_signer` | the signer is identified, but the verifier doesn't trust it | `subject` |
| `invalid_typ` | `typ` is missing or not one of the expected media types | `expected`, `actual` |
| `expired` | the validity period has ended, e.g. `exp` is in the past | `expiredAt` |
| `not_yet_valid` | the validity period hasn't started, e.g. `nbf` is in the future | `validFrom` |
| `expires_before_issued` | the validity period ends at or before it starts, e.g. `exp` is at or before `iat` | `issuedAt`, `expiresAt` |
| `claim_missing` | a claim the verifier requires is missing, e.g. `aud` | |
| `claim_value_mismatch` | a claim doesn't have a value the verifier expects, e.g. `aud` or `nonce` | `expected`, `actual` |
| `invalid_crit` | `crit` is invalid, e.g. it lists a parameter the header doesn't have | `parameter`, when it is about one |
| `unsupported_crit` | `crit` lists a header parameter the verifier doesn't understand | `parameter`, `understood` |

Decoding base64, base64url, hex, UTF-8 or a JWT throws an `IdentityCommonError` with an `invalid_format` issue.

#### Throwing errors

An error with one issue doesn't need an `issues` array. Pass the fields of the issue instead:

```typescript
const error = new IdentityCommonError('The signature does not verify', { code: 'invalid_signature', context: { alg: 'ES256' } })

error.issues
// [{ code: 'invalid_signature', context: { alg: 'ES256' }, message: 'The signature does not verify', path: [], severity: 'error' }]
error.message
// 'The signature does not verify'
```

A field you leave out gets a default: `message` is the message of the error, `path` is `[]` and `severity` is `'error'`. TypeScript checks `context` against `code`, so `invalid_format` without `context: { format }` doesn't compile.

When you give the issue a `message`, the message of the error lists the issue:

```typescript
new IdentityCommonError('Invalid JWS', { code: 'invalid_format', path: ['signature'], message: 'not base64url', context: { format: 'base64url' } }).message
// 'Invalid JWS\n  - signature: not base64url (invalid_format)'
```

### Validation

Validators return `{ valid, issues }`, with the issues of [Errors](#errors). `valid` is `false` when any issue has the severity `error`:

```typescript
for (const issue of result.issues) {
  if (issue.code === 'expired') console.log(issue.context.expiredAt)
}
```

A validator collects its issues with `ValidationIssues`, which checks that each code gets its context. Validators parse with `parseWithSchema(schema, value, { codes })`, which gives the issues of a zod schema as validation issues, with the path zod gives them. Checks in a zod schema add theirs with `addValidationIssue`. The issues zod reports itself get a schema code, e.g. `invalid_type`.

```typescript
import { addValidationIssue, ValidationIssues } from '@owf/identity-common'

const issues = new ValidationIssues<'expired' | 'missing_name'>()
issues.add({ code: 'expired', path: ['exp'], message: 'Expired', context: { expiredAt } })
issues.result() // { valid: false, issues: [...] }

z.object({ exp: z.number(), iat: z.number() }).superRefine((payload, ctx) => {
  if (payload.exp > payload.iat) return
  addValidationIssue(ctx, {
    code: 'expires_before_issued',
    path: ['exp'],
    message: 'exp must be after iat',
    context: { issuedAt: secondsToDate(payload.iat), expiresAt: secondsToDate(payload.exp) },
  })
})
```

`parseWithSchema` returns a `SchemaParseResult`: `{ success: true, data }` or `{ success: false, issues }`. `parseWithErrorHandling(schema, value, message)` parses without `codes` and throws a `ValidationError` with the issues. Its message, built by `validationErrorMessage`, lists the errors with their path, never the parsed value. A union that no member matches lists its members as numbered options, each with its errors. Give the members a label, e.g. the version of a specification, with `unionParams`:

```typescript
import { unionParams } from '@owf/identity-common'

const zMetadata = z.union([zMetadataV1, zMetadataDraft11], unionParams('Invalid metadata', ['version 1.0', 'draft 11']))
```

`zTyp('dpop+jwt')` validates a JOSE `typ` header and `isJwtTyp(typ, 'dpop+jwt')` compares one. Both accept the `typ` in any casing and with the `application/` prefix (RFC 7515 Section 4.1.9), so compare a parsed `typ` with `isJwtTyp`, not with `===`.

`zUrl` validates an absolute URL, such as an `https` URL or a DID URL, and keeps it as given. Unlike `z.url()`, which trims the value and drops a tab or line break in it, it rejects a value with whitespace, a control character, a backslash or an invisible character such as a zero-width space anywhere (RFC 3986 Section 2), as the URL it parses to would not be the value.

`isMediaType(contentType, CommonMediaTypes.Json)` compares a `Content-Type` value with one or more media types, ignoring casing and parameters (RFC 9110 Section 8.3), so `application/json; charset=utf-8` matches and `application/json-seq` does not. `extractMediaType` returns the normalized `type/subtype`, and `createAcceptHeader` builds an `Accept` header with quality values in order of preference. `CommonMediaTypes` has the media types that are not specific to one specification, such as `Json`, `Jwt` and `JwkSet`.

### Fetching

The packages of this repository fetch through `fetchWithLimits`, which reads the body of every response within a maximum size. They take a `fetch` (`FetchCallback`) and `fetchLimits` (`FetchLimits`), and pass them on. Each package defines the types of what it fetches, e.g. `MdocFetchType` of `@owf/mdoc` or `Openid4vcFetchType` of `@openid4vc/utils`, so a callback passed to a package only gets the types of that package:

```typescript
import type { FetchCallback, FetchLimits } from '@owf/identity-common'

// Gets what is fetched as its third argument, e.g. to apply a timeout or a cache per type. The global fetch fits too.
const fetch: FetchCallback = (input, init, { type }) =>
  globalThis.fetch(input, { ...init, signal: AbortSignal.timeout(type === 'statusList' ? 30_000 : 10_000) })

const fetchLimits: FetchLimits = {
  maxResponseBytes: 5 * 1024 * 1024,
  maxResponseBytesByType: { statusList: 16 * 1024 * 1024 },
}
```

The limit for a type is `maxResponseBytesByType[type]`, else `maxResponseBytes`, else the default of the package for the type, such as 16 MiB for a status list, else 10 MiB. A response with a larger `Content-Length` is rejected before its body is read, and a body stream is cancelled once it is larger, with an `IdentityCommonError`. Where fetch has no body stream, as in React Native without Expo, the body is read whole and checked afterwards. The fetch callback therefore does not have to limit the size itself.

`fetchWithLimits(options, { type, url, init, accept, defaultMaxResponseBytes })` returns a `Response` that holds the body in memory. `fetchAndParse` also parses the body of a response with a 2xx status with `parse`, e.g. with a zod schema or into a class instance. When `accept` is given, a response with a 2xx status of another media type is rejected with an `IdentityCommonError`, while a response with another status is returned without `data`, whatever its media type:

```typescript
import { fetchAndParse } from '@owf/identity-common'

const { response, data } = await fetchAndParse(
  { fetch, fetchLimits },
  { type: 'identifierList', url, accept: 'application/identifierlist+cwt', parse: (body) => IdentifierListCwt.fromToken(body) }
)
```

## Related Packages

This package is part of the Identity Common TypeScript project:

- [`@owf/jose`](https://github.com/openwallet-foundation-labs/identity-common-ts/tree/main/packages/jose) - JOSE/JWT implementation
- [`@owf/cose`](https://github.com/openwallet-foundation-labs/identity-common-ts/tree/main/packages/cose) - COSE/CWT implementation
- [`@owf/x509`](https://github.com/openwallet-foundation-labs/identity-common-ts/tree/main/packages/x509) - X.509 certificate utilities

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

### Requirements

Your environment must provide:

- `URL` and `URLSearchParams` implementations
- A global `fetch` implementation (or provide it via callbacks), and global `Headers` and `Response`
- Global `TextEncoder` and `TextDecoder` implementations

### React Native

When using these libraries in React Native you may need to add a polyfill for `TextDecoder`.

You can confirm this by checking if `global.TextDecoder` is available. It should be available for React Native > 0.85 or Expo SDK > 52.

If it is not available, make sure to add a polyfill like [this one](https://github.com/EvanBacon/text-decoder).

The `fetch` of React Native without Expo does not stream the body of a response, so a response is read whole before its size can be checked. Use a `fetch` that streams the body, such as the one of Expo (`expo/fetch`) or [`react-native-nitro-fetch`](https://github.com/margelo/react-native-nitro-fetch), so that the packages stop reading a response once it is larger than its limit (see [Fetching](#fetching)).

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
