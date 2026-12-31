import { DateOnly, zUint8Array } from '@owf/cose'
import { zNonEmptyString } from '@owf/identity-common'
import { z } from 'zod'

/** Counts characters, where `length` counts a character outside of the BMP twice */
const hasAtMost150Characters = (value: string) => Array.from(value).length <= 150

/** Piped, as a `refine` on `z.instanceof` turns its `invalid_type` issue into a custom one */
export const zNonEmptyBytes = zUint8Array.pipe(
  z.custom<Uint8Array>((bytes) => (bytes as Uint8Array).length > 0, 'Expected a non-empty byte string')
)

export const zTextMax150 = zNonEmptyString.refine(hasAtMost150Characters, 'Expected at most 150 characters')

/** An ISO 3166-1 alpha-2 country code. Only the format is checked, as the list of codes changes. */
export const zCountryCode = z.string().regex(/^[A-Z]{2}$/, 'Expected an ISO 3166-1 alpha-2 country code')

/** An ISO 3166-2 country subdivision code, e.g. `US-NY` */
export const zCountrySubdivisionCode = z
  .string()
  .regex(/^[A-Z]{2}-[A-Z0-9]{1,3}$/, 'Expected an ISO 3166-2 country subdivision code')

const isValidDate = (date: unknown) => {
  try {
    return (date as DateOnly).toISOString() !== ''
  } catch {
    // A `DateOnly` of a string that is not a date throws a RangeError
    return false
  }
}

/** A CDDL `full-date`: `#6.1004(tstr)` */
export const zFullDate = z.instanceof(DateOnly).pipe(z.custom<DateOnly>(isValidDate, 'Expected a valid date'))

/** A CDDL `tdate / full-date` */
export const zDateTimeOrFullDate = z.union([z.date(), zFullDate])

/** A CDDL `uint`. cbor-x only encodes an integer of up to 32 bits as an integer, and a larger one as a float. */
export const zUint = z.uint32()

/**
 * A CBOR map with text keys, as an object or as the `Map` it is decoded to
 */
export const zTextMap = <Schema extends z.ZodType>(schema: Schema) =>
  z.preprocess((value) => (value instanceof Map ? Object.fromEntries(value) : value), schema) as unknown as z.ZodType<
    z.output<Schema>,
    z.input<Schema> | Map<string, unknown>
  >
