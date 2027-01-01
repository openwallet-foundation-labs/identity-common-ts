import { zUint8Array } from '@owf/cose'
import { zNonEmptyString } from '@owf/identity-common'
import { z } from 'zod'
import {
  zCountryCode,
  zCountrySubdivisionCode,
  zDateTimeOrFullDate,
  zFullDate,
  zTextMap,
  zTextMax150,
} from './elements'

/** The document type and the namespace of a PID, which are the same (PID Rulebook 3.1.1) */
export const eudiPidNamespace = 'eu.europa.ec.eudi.pid.1'

/**
 * The data elements of the namespace `eu.europa.ec.eudi.pid.1` of an EU PID (PID Rulebook 1.7, sections 2 and 3.1).
 * Other attributes belong in a domestic namespace, e.g. `eu.europa.ec.eudi.pid.de.1` (ARF Annex 2, PID_06).
 *
 * A PID has all required elements when it is issued. A presentation only has the disclosed ones, so use
 * `zEudiPidElements.partial()` for it.
 *
 * @see https://github.com/eu-digital-identity-wallet/eudi-doc-attestation-rulebooks-catalog/blob/main/rulebooks/pid/pid-rulebook.md
 */
export const zEudiPidElements = z.strictObject({
  family_name: zTextMax150,
  given_name: zTextMax150,
  birth_date: zFullDate,
  place_of_birth: zTextMap(
    z
      .strictObject({
        country: zCountryCode.exactOptional(),
        region: zNonEmptyString.exactOptional(),
        locality: zNonEmptyString.exactOptional(),
      })
      .refine((place) => Object.keys(place).length > 0, 'Expected at least one of country, region or locality')
  ),
  nationality: z.array(zCountryCode).min(1),
  issuing_authority: zTextMax150,
  issuing_country: zCountryCode,
  // Only mandatory from 24 months after the regulation amending CIR 2024/2977 enters into force (section 2.2), and
  // empty when the user opts out (ARF Annex 2, PID_03)
  portrait: zUint8Array.exactOptional(),
  resident_address: zTextMax150.exactOptional(),
  resident_country: zCountryCode.exactOptional(),
  resident_state: zTextMax150.exactOptional(),
  resident_city: zTextMax150.exactOptional(),
  resident_postal_code: zTextMax150.exactOptional(),
  resident_street: zTextMax150.exactOptional(),
  personal_administrative_number: zTextMax150.exactOptional(),
  family_name_birth: zTextMax150.exactOptional(),
  given_name_birth: zTextMax150.exactOptional(),
  sex: z.literal([0, 1, 2, 3, 4, 5, 6, 9]).exactOptional(),
  email_address: zTextMax150.regex(/^.+@[^\s@]+$/, 'Expected an email address').exactOptional(),
  mobile_phone_number: zTextMax150
    .regex(/^\+[0-9]+$/, "Expected a '+' followed by the country code and the number")
    .exactOptional(),
  expiry_date: zDateTimeOrFullDate.exactOptional(),
  document_number: zTextMax150.exactOptional(),
  issuing_jurisdiction: zCountrySubdivisionCode.exactOptional(),
  issuance_date: zDateTimeOrFullDate.exactOptional(),
  trust_anchor: zTextMax150.exactOptional(),
  attestation_legal_category: zTextMax150.exactOptional(),
})

/** The data elements of an EU PID, see {@link zEudiPidElements} */
export type EudiPidElements = z.input<typeof zEudiPidElements>
