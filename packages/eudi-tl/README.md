# @owf/eudi-tl

[![npm version](https://img.shields.io/npm/v/@owf/eudi-tl)](https://npmjs.com/package/@owf/eudi-tl)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

Parse and verify **ETSI TS 119 612** XML Trusted Lists (`TrustServiceStatusList`)
and expose normalized trust anchors.

It is the XML counterpart of [`@owf/eudi-lote`](https://www.npmjs.com/package/@owf/eudi-lote)
(ETSI TS 119 602, JSON): both formats resolve to the same normalized notion of a
trust anchor, so a verifier can consume either and, for example, derive AKIs
(SubjectKeyIdentifiers) to send to a wallet.

## Why

EUDI-context trust lists are published as **TS 119 602 (LoTE, JSON)**, but many
existing trust services are published as classic **TS 119 612 (XML)** — both the
standard eIDAS national lists (e.g. `TSLType/EUgeneric`, `TrstSvc/Svctype/*`,
`Svcstatus/*`) and other profiled lists. The parser and signature verification
are agnostic to the concrete URIs; profile-specific expectations are supplied by
the caller as a `ProfileRule`.

## Specification Reference

- [ETSI TS 119 612](https://www.etsi.org/deliver/etsi_ts/119600_119699/119612/02.03.01_60/ts_119612v020301p.pdf) - Trusted Lists

## Installation

```bash
# Using npm
npm install @owf/eudi-tl

# Using pnpm
pnpm add @owf/eudi-tl

# Using yarn
yarn add @owf/eudi-tl
```

## Usage

### Loading a trusted list (verify, then parse)

```typescript
import {
  ACTIVE_SERVICE_STATUSES,
  loadTrustedList,
  getTrustAnchors,
} from '@owf/eudi-tl';

// Verify the list's XAdES signature, then parse it. Pins the scheme operator
// certificate(s) so a list signed by some other key fails closed.
const trustedList = await loadTrustedList(xml, {
  trustAnchors: [schemeOperatorCertDer],
});

// Flatten to individual anchors, keeping only active (granted) services.
const anchors = getTrustAnchors(trustedList, {
  serviceStatus: ACTIVE_SERVICE_STATUSES,
});

for (const anchor of anchors) {
  // anchor.certificate          — base64 DER, when the list embeds one
  // anchor.subjectKeyIdentifier — lowercase hex, for AKI queries
  // anchor.serviceTypeIdentifier / anchor.serviceStatus / anchor.providerName
}
```

### Following the EU hierarchy (LOTL → national lists)

The EU **List of Trusted Lists** is the root of the eIDAS hierarchy: it points
to every national list and publishes, for each one, the certificate(s) that list
is signed with. So only the LOTL's own signers have to be pinned — the anchors
of the national lists come from the LOTL itself:

```typescript
import {
  getEuLotlTrustAnchors,
  getPointerSigningCertificates,
  loadEuLotl,
  loadTrustedList,
} from '@owf/eudi-tl';

// Verified against the LOTL signing certificates shipped with this package.
const lotl = await loadEuLotl(lotlXml);

// The Spanish list's anchors, as published by the LOTL.
const anchors = getPointerSigningCertificates(lotl, { schemeTerritory: 'ES' });
const esList = await loadTrustedList(esXml, { trustAnchors: anchors });
```

Each pointer has the `mimeType` of the list it points to, which
`getPointerSigningCertificates` filters by as well, so a verifier can skip the
PDF form of a list that the LOTL points to next to the XML:

```typescript
const xmlPointers = (lotl.pointersToOtherLists ?? []).filter(
  (pointer) => pointer.mimeType?.toLowerCase() === 'application/vnd.etsi.tsl+xml',
);
```

`loadEuLotl` verifies the signature against `getEuLotlTrustAnchors()` and checks
the `TrustedListProfiles.euLotl` profile. Pass your own `trustAnchors` to
override the shipped set.

`loadTrustedList` requires `trustAnchors`, and an empty list fails closed, for
example when the LOTL has no pointer with a certificate for the territory.

#### Why the LOTL signers are pinned, and how to update them

The shipped set (`EU_LOTL_SIGNING_CERTIFICATES`, with its
`EU_LOTL_ANCHORS_PROVENANCE`) is the one out-of-band anchor the hierarchy needs:
it cannot be bootstrapped from the LOTL itself, since a forged list would carry
a forged self-pointer. The European Commission publishes it in the Official
Journal, which the provenance record links.

Those certificates rotate, so a deployment can stay current without waiting for
a release of this package:

1. pass your own `trustAnchors`, e.g. from configuration;
2. read the currently published set from a verified LOTL's self-pointer and
   persist it — a rotation is always announced in a list that is still signed by
   the previous generation of keys:

   ```typescript
   const current = getPointerSigningCertificates(lotl, {
     tslType: TslType.EUlistofthelists,
   });
   ```

3. if the pinned set has fallen behind entirely, follow the pivot LOTLs
   advertised in the list's `SchemeInformationURI`.

`scripts/refresh-lotl-anchors.mts` regenerates the shipped constant from the
live LOTL, verifying it against the currently pinned set first.

### Parsing without signature verification

`parseTrustedList` performs no signature check — use it for lists whose
authenticity is established elsewhere, or for inspection:

```typescript
import { parseTrustedList, validateTrustedList } from '@owf/eudi-tl';

const trustedList = parseTrustedList(xml);
const { valid, issues } = validateTrustedList(trustedList);
```

Each issue has a `severity`, a `code`, a `path` into the list, such as
`['providers', 0, 'services', 1, 'serviceStatus']`, and a `message`, the same
`ValidationIssue` that the other validators of this repository return.

The certificates embedded in a list are parsed with the `asn1js` defaults
(`maxDepth` 100, `maxNodes` 10000, `maxContentLength` 16MB). Pass
`certificateParseOptions` to bound that work more tightly on untrusted input —
`parseTrustedList`, `loadTrustedList` and `loadEuLotl` all accept it:

```typescript
const trustedList = parseTrustedList(xml, {
  certificateParseOptions: { berOptions: { maxDepth: 20, maxNodes: 2000 } },
});
```

A certificate that exceeds the limits fails to parse like any other malformed
one: its `subjectKeyIdentifier` falls back to the `X509SKI` element published
alongside it, if any.

### Verifying the signature only

```typescript
import { verifyTrustedListSignature } from '@owf/eudi-tl';

const { signerCertificateBase64 } = await verifyTrustedListSignature(xml, {
  trustAnchors: [schemeOperatorCertDer], // optional but recommended
});
```

The signature must verify with the key of a pinned certificate in its
`KeyInfo`, and the list must have exactly one `ds:Signature`, as a child of its
root. Before any transform runs, the signature is checked against the profile of
ETSI TS 119 612 Annex B: it may only use the enveloped-signature transform and
canonicalization, each once per reference, and it must reference the
`TrustServiceStatusList` itself (`URI=""` or the `Id` of the root) and otherwise
only its XAdES `SignedProperties`. Without `trustAnchors`, only the cryptographic validity of the enveloped
signature is checked — that proves integrity, not trust. Production callers
should always pin the scheme operator certificate(s); `loadTrustedList` requires
them.

Verification uses the global Web Crypto API by default. To run it through a
reviewed or policy-constrained engine ("bring your own crypto"), install your
implementation once during start-up:

```typescript
import { setTrustedListCrypto } from '@owf/eudi-tl';

setTrustedListCrypto(myWebCrypto);
```

The engine is process-wide by necessity, not by design: xadesjs exposes a
single global crypto engine rather than a per-call context
([xmldsigjs#119](https://github.com/PeculiarVentures/xmldsigjs/issues/119)).
A per-verification option would look isolated while still swapping that global,
so concurrent verifications with different engines would race — hence the
explicit setter. Once installed, an engine is never silently replaced by the
global one.

### Validating against a profile

Profiled ecosystems constrain the `TSLType` and the service type / status URIs
a list may use. The engine stays profile-agnostic — supply the constraints as a
`ProfileRule`:

```typescript
import { validateTrustedListProfile } from '@owf/eudi-tl';

const result = validateTrustedListProfile(trustedList, {
  name: 'my-profile',
  tslType: 'https://example.org/lists/tsl-type',
  serviceTypes: ['https://example.org/service-type/issuance'],
  serviceStatuses: ['https://example.org/service-status/active'],
});
```

For common ecosystems, ready-made rules ship as `TrustedListProfiles` so you
don't have to hand-write the URIs:

```typescript
import { TrustedListProfiles, validateTrustedListProfile } from '@owf/eudi-tl';

// EU LOTL, generic eIDAS national list, or EU Age Verification.
validateTrustedListProfile(trustedList, TrustedListProfiles.ageVerification);
```

A profile is an allowlist (matched after the structural schema): the `TSLType`
must match and every service type / status must be permitted. That fits curated,
homogeneous lists (e.g. Age Verification) directly; `euGeneric` therefore permits
all standard ETSI statuses and qualified service types — including the
withdrawn/ceased entries national lists retain — rather than narrowing to active
CAs. Narrow further with your own `ProfileRule` when you need to.

## Error Handling

All failures throw a `TrustedListError`. The code of its issues says what failed:

| Code | Failure |
| --- | --- |
| `invalid_format` | The XML is not well-formed or not a TS 119 612 `TrustServiceStatusList` (`format` `xml`), its `ds:Signature` is not well-formed (`xmldsig`), or the signature does not follow the profile of TS 119 612 (`ETSI TS 119 612`) |
| A schema code or a code of `TRUSTED_LIST_VALIDATION_CODES` | The list does not conform to the schema or a profile |
| `missing_value` | The list has no `ds:Signature` |
| `invalid_signature` | The signature does not verify, or could not be verified |
| `key_not_found` | The signature has no `X509Certificate` in its `KeyInfo` |
| `untrusted_signer` | The signer is not among the `trustAnchors` |
| `invalid_argument` | `trustAnchors` is missing or empty |

Treat a signature failure as fail-closed. When a failure wraps an underlying error, such as a crypto error during verification, it is the `cause`.

```ts
try {
  await loadTrustedList(xml, { trustAnchors })
} catch (error) {
  if (error instanceof TrustedListError && error.findIssue('untrusted_signer')) {
    // Not signed by a pinned scheme operator
  }
}
```

## Test Fixtures

The test suite uses two small synthetic lists generated by
`scripts/generate-test-fixtures.mts`: an unsigned list exercising the parser
and a signed sample (throwaway self-signed test certificates) exercising XAdES
verification. The suite only verifies signatures — it never signs.

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

Verifying a signature uses the global Web Crypto API, unless you install another implementation with `setTrustedListCrypto`.

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
