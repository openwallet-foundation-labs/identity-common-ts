import { zUint8Array } from '@owf/cose'
import { zNonEmptyString } from '@owf/identity-common'
import { z } from 'zod'
import {
  zCountryCode,
  zCountrySubdivisionCode,
  zDateTimeOrFullDate,
  zFullDate,
  zNonEmptyBytes,
  zTextMap,
  zTextMax150,
  zUint,
} from './elements'

// The text of ISO/IEC 18013-5 is not public. The rules below are the ones public sources state:
// - the AAMVA mDL Implementation Guidelines 1.6, section 3.2, quote the elements of 7.2.1 Table 5 they amend
// - https://github.com/spruceid/isomdl and https://github.com/openwallet-foundation/multipaz implement the table

export const mdlDocType = 'org.iso.18013.5.1.mDL'
export const mdlNamespace = 'org.iso.18013.5.1'

/** Text that "shall only use latin1b characters and shall have a maximum length of 150 characters" (7.2.1) */
const zLatin1Text = zTextMax150.regex(/^[\u0020-\u007e\u00a0-\u00ff]*$/, 'Expected only Latin-1 characters')

/** `DrivingPrivilege` of ISO/IEC 18013-5 7.2.4 */
export const zMdlDrivingPrivilege = z.strictObject({
  vehicle_category_code: zNonEmptyString,
  issue_date: zFullDate.exactOptional(),
  expiry_date: zFullDate.exactOptional(),
  codes: z
    .array(
      zTextMap(
        z.strictObject({
          code: zNonEmptyString,
          sign: zNonEmptyString.exactOptional(),
          value: zNonEmptyString.exactOptional(),
        })
      )
    )
    .min(1)
    .exactOptional(),
})

type Digit = '0' | '1' | '2' | '3' | '4' | '5' | '6' | '7' | '8' | '9'

/** `age_over_NN` of ISO/IEC 18013-5 7.2.5, for `NN` from `00` to `99` */
const ageOverElements = Object.fromEntries(
  Array.from({ length: 100 }, (_, nn) => [`age_over_${String(nn).padStart(2, '0')}`, z.boolean().exactOptional()])
) as Record<`age_over_${Digit}${Digit}`, z.ZodExactOptional<z.ZodBoolean>>

/**
 * The data elements of the namespace `org.iso.18013.5.1` of an mDL (ISO/IEC 18013-5 7.2).
 *
 * An mDL has all required elements when it is issued. A presentation only has the disclosed ones, so use
 * `zMdlElements.partial()` for it.
 */
export const zMdlElements = z.strictObject({
  family_name: zLatin1Text,
  given_name: zLatin1Text,
  birth_date: zFullDate,
  issue_date: zDateTimeOrFullDate,
  expiry_date: zDateTimeOrFullDate,
  issuing_country: zCountryCode,
  issuing_authority: zLatin1Text,
  document_number: zLatin1Text,
  portrait: zNonEmptyBytes,
  // May be empty, for the mDL equivalent of an identification card (AAMVA 1.6, section 3.2, on 7.2.4)
  driving_privileges: z.array(zTextMap(zMdlDrivingPrivilege)),
  un_distinguishing_sign: zNonEmptyString,
  administrative_number: zLatin1Text.exactOptional(),
  // ISO/IEC 5218
  sex: z.literal([0, 1, 2, 9]).exactOptional(),
  height: zUint.exactOptional(),
  weight: zUint.exactOptional(),
  eye_colour: z
    .enum(['black', 'blue', 'brown', 'dichromatic', 'grey', 'green', 'hazel', 'maroon', 'pink', 'unknown'])
    .exactOptional(),
  hair_colour: z
    .enum(['bald', 'black', 'blond', 'brown', 'grey', 'red', 'auburn', 'sandy', 'white', 'unknown'])
    .exactOptional(),
  birth_place: zLatin1Text.exactOptional(),
  resident_address: zLatin1Text.exactOptional(),
  portrait_capture_date: z.date().exactOptional(),
  age_in_years: zUint.exactOptional(),
  age_birth_year: zUint.exactOptional(),
  ...ageOverElements,
  issuing_jurisdiction: zCountrySubdivisionCode.exactOptional(),
  nationality: zCountryCode.exactOptional(),
  resident_city: zLatin1Text.exactOptional(),
  resident_state: zLatin1Text.exactOptional(),
  resident_postal_code: zLatin1Text.exactOptional(),
  resident_country: zCountryCode.exactOptional(),
  biometric_template_face: zUint8Array.exactOptional(),
  biometric_template_finger: zUint8Array.exactOptional(),
  biometric_template_signature_sign: zUint8Array.exactOptional(),
  biometric_template_iris: zUint8Array.exactOptional(),
  family_name_national_character: zNonEmptyString.exactOptional(),
  given_name_national_character: zNonEmptyString.exactOptional(),
  signature_usual_mark: zNonEmptyBytes.exactOptional(),
  // Second edition, as implemented by multipaz
  resident_street: zNonEmptyString.exactOptional(),
  expiry_date_after_validuntil: z.boolean().exactOptional(),
})

/** The data elements of an mDL, see {@link zMdlElements} */
export type MdlElements = z.input<typeof zMdlElements>
