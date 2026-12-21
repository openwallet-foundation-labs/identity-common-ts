/**
 * Provided attestations check
 *
 * Compares the credential configurations an OpenID4VCI issuer offers with the attestations it registered,
 * as listed in the `provides_attestations` of its registration certificate (ETSI TS 119 475 Table 8),
 * which follow the shape of a DCQL Credential Query without claims.
 */

import {
  errorMessageValue,
  type ValidationIssueOf,
  ValidationIssues,
  type ValidationResult,
} from '@owf/identity-common'
import { metaCovered } from './over-asking'
import type { ProvidedAttestation } from './types'

/** Codes of the issues of {@link checkProvidedAttestations} */
export const PROVIDED_ATTESTATIONS_CODES = {
  /** No registered attestation has the offered format and covers the `meta` of the offered credential */
  ATTESTATION_NOT_REGISTERED: 'attestation_not_registered',
} as const

export type ProvidedAttestationsCode = (typeof PROVIDED_ATTESTATIONS_CODES)[keyof typeof PROVIDED_ATTESTATIONS_CODES]

/**
 * An issue of {@link checkProvidedAttestations}, with a path into the offered credential configurations,
 * e.g. `['pid_sd_jwt', 'vct']`.
 */
export type ProvidedAttestationsIssue = ValidationIssueOf<ProvidedAttestationsCode>

/** `valid` when every offered credential is registered */
export type ProvidedAttestationsResult = ValidationResult<ProvidedAttestationsIssue>

/**
 * An offered credential configuration, an entry of the `credential_configurations_supported` of the
 * OpenID4VCI 1.0 issuer metadata. Only the properties that give its DCQL `meta` are read.
 */
export interface OfferedCredentialConfiguration {
  format: string
  /** SD-JWT VC type, given as `vct_values` */
  vct?: string
  /** mdoc document type, given as `doctype_value` */
  doctype?: string
  /** W3C VC types, given as `type_values` */
  credential_definition?: { type?: readonly string[] }
}

/**
 * The DCQL `meta` of an offered credential (OpenID4VP 1.0 Appendix B), and the path of the property it is read from
 */
function getOfferedMeta(configuration: OfferedCredentialConfiguration): {
  meta: Record<string, unknown>
  path: string[]
} {
  if (typeof configuration.vct === 'string') return { meta: { vct_values: [configuration.vct] }, path: ['vct'] }
  if (typeof configuration.doctype === 'string') {
    return { meta: { doctype_value: configuration.doctype }, path: ['doctype'] }
  }
  const type = configuration.credential_definition?.type
  if (Array.isArray(type)) return { meta: { type_values: [type] }, path: ['credential_definition', 'type'] }
  return { meta: {}, path: [] }
}

/**
 * Check that an OpenID4VCI issuer offers no credential beyond the attestations it registered in the
 * `provides_attestations` of its registration certificate (ETSI TS 119 475 Table 8).
 *
 * An offered credential needs a registered attestation of the same format whose `meta` the offered
 * credential stays within, as {@link checkOverAsking} matches a requested credential. The `meta` of an
 * offered credential is the one a DCQL query would have for it: `vct_values` with its `vct`,
 * `doctype_value` with its `doctype`, or `type_values` with its `credential_definition.type`.
 *
 * Only registration certificates with an attestation provider entitlement can register attestations, so
 * check {@link hasAttestationProviderEntitlement} on the certificate before.
 *
 * @param credentialConfigurations The offered credential configurations, by their id, e.g. those of
 *   `credential_configurations_supported` that the credential offer names
 * @param providedAttestations The `provides_attestations` of the registration certificate payload
 */
export function checkProvidedAttestations(
  credentialConfigurations: Readonly<Record<string, OfferedCredentialConfiguration>>,
  providedAttestations: readonly ProvidedAttestation[] = []
): ProvidedAttestationsResult {
  const issues = new ValidationIssues<ProvidedAttestationsCode>()

  for (const [id, configuration] of Object.entries(credentialConfigurations)) {
    const { meta, path } = getOfferedMeta(configuration)
    const sameFormat = providedAttestations.filter((registered) => registered.format === configuration.format)
    if (sameFormat.some((registered) => metaCovered(meta, registered.meta))) continue

    // The id, format and meta are of the issuer metadata, so they are escaped for the message
    const label = `Credential configuration ${errorMessageValue(id)}`
    const format = errorMessageValue(configuration.format)
    issues.add({
      code: PROVIDED_ATTESTATIONS_CODES.ATTESTATION_NOT_REGISTERED,
      path: sameFormat.length === 0 ? [id, 'format'] : [id, ...path],
      message:
        sameFormat.length === 0
          ? `${label} is a ${format} credential, and none of this format is registered`
          : `${label} is a ${format} credential with meta ${errorMessageValue(JSON.stringify(meta))}, which no registered ${format} attestation covers`,
    })
  }

  return issues.result()
}
