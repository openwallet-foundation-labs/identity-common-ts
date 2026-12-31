---
'@owf/mdoc': minor
---

Validate and type the data elements of the mDL (`org.iso.18013.5.1`, ISO/IEC 18013-5 7.2) and the EU PID (`eu.europa.ec.eudi.pid.1`, PID Rulebook 1.7) when an mdoc is issued. `Issuer.sign` and `IssuerSignedBuilder.sign` throw an `InvalidDataElementsError`, whose `issues` name each element, and `addIssuerNamespace` types the elements of both namespaces. Other namespaces take any element, and received mdocs are not validated. `zMdlElements` and `zEudiPidElements` are exported to validate them yourself.

**Breaking:** an mDL or PID that is issued needs all required elements, with the specified types: e.g. `birth_date` is a `DateOnly` instead of a string, and `portrait` a `Uint8Array`. Elements the specification does not define, such as `age_over_18` in the PID namespace, are rejected. Move them to a domestic namespace, e.g. `eu.europa.ec.eudi.pid.de.1` or `org.iso.18013.5.1.US`.
