import { type CommonValidationCode, IdentityError, type ValidationIssueOf } from '@owf/identity-common'
import type { TrustedListValidationIssue } from './validate'

/**
 * The error of every trusted-list failure, with an issue for each. The code says what failed:
 * `invalid_format` for XML that is not a TS 119 612 `TrustServiceStatusList`, a schema or profile code
 * for a list that does not conform, and `missing_value`, `invalid_signature`, `key_not_found` or
 * `untrusted_signer` for its signature.
 *
 * A trusted list whose signature fails must not be used to trust credentials.
 */
export class TrustedListError extends IdentityError<
  TrustedListValidationIssue | ValidationIssueOf<CommonValidationCode>
> {}
