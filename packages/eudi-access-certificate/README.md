# @owf/eudi-access-certificate

[![npm version](https://img.shields.io/npm/v/@owf/eudi-access-certificate)](https://npmjs.com/package/@owf/eudi-access-certificate)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE)

Parse, validate and create EUDI **wallet-relying party access certificates** as specified in
[ETSI TS 119 411-8 V1.1.1](https://www.etsi.org/deliver/etsi_ts/119400_119499/11941108/01.01.01_60/ts_11941108v010101p.pdf)
(Access Certificate Policy for EUDI Wallet Relying Parties).

This package is a profile on top of [`@owf/x509`](../x509). `@owf/x509` handles the generic X.509 work: parsing,
creation, signature verification and CRLs. This package adds what TS 119 411-8 defines: the policy identifiers, the
subject and contact requirements, and the QC statements for qualified policies. Like `@owf/x509`, it runs on servers,
in browsers and in React Native, and signing is a callback.

## Installation

```bash
# Using npm
npm install @owf/eudi-access-certificate @owf/x509

# Using pnpm
pnpm add @owf/eudi-access-certificate @owf/x509

# Using yarn
yarn add @owf/eudi-access-certificate @owf/x509
```

## Usage

### Parsing

```typescript
import { parseAccessCertificate } from '@owf/eudi-access-certificate'

// PEM, base64 encoded DER, or DER bytes, e.g. the first entry of an x5c header
const ac = parseAccessCertificate(pem)

ac.policies           // ['QCP-l-eudiwrp']
ac.subjectType        // 'legal' | 'natural'
ac.qualified          // true for QCP-n-eudiwrp / QCP-l-eudiwrp
ac.subjectIdentifier  // { type: 'VAT', countryCode: 'DE', identifier: '123456789', ... }
ac.contact            // { uris, emails, phoneNumbers } from the SAN (GEN-6.6.1-07)

ac.certificate        // the generic @owf/x509 Certificate
ac.certificate.subject.commonName               // trade or service name (GEN-6.1.1-04)
ac.certificate.policies[0].cpsUris              // GEN-6.6.1-06
ac.certificate.subjectAlternativeNames.dnsNames // e.g. for the OpenID4VP x509_san_dns client identifier
```

If you already have a parsed certificate from `@owf/x509`, use `toAccessCertificate(certificate)`.

#### Relation to registration certificates

A registration certificate (ETSI TS 119 475, see [`@owf/eudi-registration-certificate`](../eudi-registration-certificate)) is bound to the access certificate
through its `sub` claim. `getAccessCertificateSubjectIdentifier(ac)` returns the value to compare it with: the
`organizationIdentifier` for legal persons, or the `serialNumber` for natural persons. It throws an
`AccessCertificateError` when the certificate does not have that identifier, or when its subject type is
unknown.

```typescript
import { getAccessCertificateSubjectIdentifier } from '@owf/eudi-access-certificate'
import { validateRegistrationCertificate } from '@owf/eudi-registration-certificate'

const result = validateRegistrationCertificate(header, payload, {
  accessCertificateSub: getAccessCertificateSubjectIdentifier(ac),
})
```

### Validation

`validateAccessCertificate` checks the certificate profile of TS 119 411-8 clause 6.6.1 and the profiles it
references (ETSI EN 319 412-1/-2/-3/-5), with these codes of `ACCESS_CERTIFICATE_VALIDATION_CODES`:

| Code | Severity | Requirement |
|------|----------|-------------|
| `missing_policy` / `conflicting_policies` | error | GEN-6.6.1-03: a TS 119 411-8 policy OID (or an accepted TSP OID); natural and legal policies must not be mixed |
| `missing_cps_uri` | error | GEN-6.6.1-06 |
| `missing_contact` | error | GEN-6.6.1-07: SAN website, telephone number or email address |
| `missing_organization_identifier` / `invalid_organization_identifier` / `invalid_greece_country_code` | error | GEN-6.6.1-05 (legal persons) |
| `unknown_subject_type` | error | The certificate is not recognizable as one of a natural or of a legal person |
| `missing_common_name` / `missing_country_name` / `missing_organization_name` | error | EN 319 412-2 / 412-3 |
| `missing_natural_person_name` | error | EN 319 412-2: givenName and/or surname, or pseudonym |
| `missing_serial_number` / `invalid_serial_number` | error | GEN-6.6.1-10: the registered identifier of a natural person, encoded per EN 319 412-1 clause 5.1.3 (TS 119 475 table 3 and GEN-5.1.5-01) |
| `missing_qc_compliance` | error | GEN-6.6.1-02: qualified policies need the QcCompliance statement |
| `qc_type_mismatch` | warning | GEN-6.6.1-02: `esign` for natural and `eseal` for legal persons |
| `ca_certificate`, `unsupported_version`, `not_yet_valid`, `expired` | error | X.509 basics |
| `missing_key_usage` / `invalid_key_usage` | error | EN 319 412-2 NAT-4.3.2-1 / EN 319 412-3 LEG-4.3.1-2: one of the key usage settings of table 1 that can sign, so with `digitalSignature` or `nonRepudiation` |

```typescript
import { parseAndValidateAccessCertificate, validateAccessCertificate } from '@owf/eudi-access-certificate'

const { valid, issues } = validateAccessCertificate(ac, {
  now: new Date(),                     // or false to skip the validity period check
  acceptedPolicyOids: ['1.2.3.4.5'],   // TSP allocated policy OIDs (GEN-6.6.1-03)
})

for (const issue of issues) {
  // e.g. error missing_contact certificate.subjectAlternativeNames (GEN-6.6.1-07)
  console.log(issue.severity, issue.code, issue.path.join('.'), issue.requirement ?? '')
}

// Or throw an AccessCertificateError with these issues when one is an error
const checked = parseAndValidateAccessCertificate(pem)
```

`createAccessCertificate` also reports `invalid_country_name`, for a `countryName` that is not an ISO 3166-1 alpha-2 code.

`valid` is `false` when any issue is an error. Each issue has a `path` into the `AccessCertificate`. `expired` and
`not_yet_valid` are the common codes of `VALIDATION_CODES` from `@owf/identity-common`, and carry the date as
`context`: `expiredAt` (the `notAfter`) or `validFrom` (the `notBefore`).

### Signature and revocation checks

These are generic X.509 operations. Run them with `@owf/x509` on `ac.certificate`:

```typescript
import { checkRevocation, parseCrl, verifyCertificateSignature } from '@owf/x509'

const signed = await verifyCertificateSignature(ac.certificate, providerCaPem, verifier)

// REV-6.3.9-04: access certificates are revoked when the registration is suspended or cancelled
const crl = parseCrl(await fetchCrl(ac.certificate.crlDistributionPoints[0]))
const status = await checkRevocation({ certificate: ac.certificate, crl, crlIssuerCertificate: providerCaPem, verifier })
```

Take the provider CA from the trusted list of access certificate providers (see [`@owf/eudi-lote`](../eudi-lote)).

### Creation

Certificates are created without handing over any private key:

- the **issuing CA key** stays wherever it lives (WebCrypto, KMS, HSM). The `signer` callback receives the DER encoded
  TBSCertificate and returns the signature.
- for the **wallet-relying party** only the public key is needed, as SPKI bytes or as a JWK. A JWK that contains
  private key material is rejected.

```typescript
import { createAccessCertificate } from '@owf/eudi-access-certificate'

const ac = await createAccessCertificate({
  policy: 'NCP-l-eudiwrp', // or 'QCP-l-eudiwrp', 'NCP-n-eudiwrp', 'QCP-n-eudiwrp'
  cpsUri: 'https://ca.example.com/cps',
  subject: {
    commonName: 'Example Shop',
    organizationName: 'Example Relying Party GmbH',
    organizationIdentifier: 'LEIXG-529900T8BM49AURSDO55',
    countryName: 'DE',
    organizationalUnitNames: ['Online Shop'],
  },
  contact: { uris: ['https://shop.example.com/support'], emails: ['support@shop.example.com'] },
  dnsNames: ['shop.example.com'],
  subjectPublicKey: relyingPartyPublicJwk,
  issuerCertificate: caPem,
  serialNumber: randomSerialHex, // at most 20 octets, generate it with your CSPRNG
  notBefore: new Date(),
  notAfter: new Date(Date.now() + 365 * 24 * 60 * 60 * 1000),
  signatureAlgorithm: 'ES256',
  crlDistributionPoints: ['https://ca.example.com/crl'],
  signer: async (tbs) => new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, caKey, new Uint8Array(tbs))),
  signatureEncoding: 'ieee-p1363', // default, as produced by WebCrypto; use 'der' for most KMS/HSM APIs
})

ac.certificate.pem
```

The certificate gets the policy OID with the CPS URI, the contact information in the SAN (telephone numbers as
`otherName` with `id-at-telephoneNumber`), `basicConstraints` `cA=false`, `keyUsage` `digitalSignature`, and an
authority key identifier taken from the issuer certificate. Qualified policies also get QC statements with
QcCompliance and QcType (`esign` / `eseal`), optionally QcSSCD, PDS locations and QcCClegislation. The result is
validated against the profile before it is returned.

If the key lives in a separate system, use `prepareAccessCertificate(options)` and
`assembleAccessCertificate(prepared, signature)`. `toCertificateTemplate(options)` returns the generic `@owf/x509`
template if you need to adjust it further.

## Out of scope

- Path building to a trust anchor
- Certificate transparency (OVR-6.4.5-02)
- Checking the wallet-relying party against the national register (REG-6.2.2-03), which is the provider's job at
  issuance

## Platform Support

This library is **platform agnostic** and works in:

- ✅ Node.js (>=22)
- ✅ Browsers (modern browsers with ES2020 support)
- ✅ React Native

Signing, signature verification and hashing are provided as callbacks.

## Contributing

See the [Contributing Guide](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/CONTRIBUTING.md) for details on how to contribute to this project.

## License

This project is licensed under the [Apache License Version 2.0](https://github.com/openwallet-foundation-labs/identity-common-ts/blob/main/LICENSE) (Apache-2.0).
