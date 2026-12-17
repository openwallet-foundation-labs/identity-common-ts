---
"@openid4vc/oauth2": minor
---

The token, pushed authorization and authorization challenge request verification check the DPoP proof `alg` against `dpop_signing_alg_values_supported` of the authorization server metadata when `allowedSigningAlgs` is not passed, as the resource request verification already does. A proof with an alg the server doesn't advertise is rejected with `invalid_dpop_proof`. The check is skipped when the metadata doesn't list DPoP signing algs. The alg is escaped in the error description.
