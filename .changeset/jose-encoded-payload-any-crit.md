---
'@owf/jose': patch
---

`signCompactJws`, `signFlattenedJws` and `signGeneralJws` take `encodePayload: false` to sign a payload that is already base64url encoded as it is, such as the `payload` of a JWS in JSON serialization that gets another signature (RFC 7515 section 5.1). The `jws` they return in JSON serialization is typed with its protected header. `decodeJwt` and `parseJws` take `understoodCriticalParameters: 'any'` to decode a token whose `crit` is checked when it is verified.
