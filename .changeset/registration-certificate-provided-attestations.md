---
'@owf/eudi-registration-certificate': patch
---

The new `checkProvidedAttestations` checks the credential configurations an OpenID4VCI issuer offers against the `provides_attestations` of its registration certificate (ETSI TS 119 475 Table 8), as `checkOverAsking` checks an OpenID4VP request against its `credentials`. It reports each offered credential whose `format` and `vct`, `doctype` or `credential_definition.type` no registered attestation covers, with the code `attestation_not_registered`.
