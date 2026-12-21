// XML Schema 1.1 Part 2 section 3.3.8 dateTimeStamp: a dateTime (section 3.3.7) with a time zone. The year has 4 digits,
// or more without a leading zero, and may be negative.
const DATE_TIME_STAMP =
  /^(-?(?:[1-9]\d{3,}|0\d{3}))-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(\.\d+)?(?:Z|([+-])(\d{2}):(\d{2}))$/

/** Section 3.3.7: a time zone offset of at most 14 hours */
const MAX_OFFSET_MINUTES = 14 * 60

/**
 * The time of an XML Schema dateTimeStamp in milliseconds since the epoch, e.g. of the `validFrom` of a verifiable
 * credential (VCDM 2.0 section 4.9), or undefined if `value` is not one, or not one a `Date` can hold. Read from its
 * fields, as `Date.parse` accepts other formats too, which differ between engines.
 */
export function dateTimeStampToMs(value: string): number | undefined {
  const match = DATE_TIME_STAMP.exec(value)
  if (!match) return undefined

  const [year, month, day, hour, minute, second, offsetHours, offsetMinutes] = [1, 2, 3, 4, 5, 6, 9, 10].map((group) =>
    Number(match[group] ?? 0)
  )
  const fraction = match[7] ?? ''
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0)
  const days = [31, leapYear ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1]
  // Section 3.3.7: 24:00:00 is the end of the day, which is the start of the next one
  const endOfDay = hour === 24 && minute === 0 && second === 0 && !/[1-9]/.test(fraction)
  if (days === undefined || day < 1 || day > days || (hour > 23 && !endOfDay) || minute > 59 || second > 59) {
    return undefined
  }

  const offset = (match[8] === '-' ? -1 : 1) * (offsetHours * 60 + offsetMinutes)
  if (offsetMinutes > 59 || Math.abs(offset) > MAX_OFFSET_MINUTES) return undefined

  const date = new Date(0)
  // setUTCFullYear keeps years 0 to 99, which Date.UTC maps to 1900 to 1999; fields past their range carry over
  date.setUTCFullYear(year, month - 1, day)
  date.setUTCHours(hour, minute - offset, second, Number(`0${fraction}`) * 1000)
  const ms = date.getTime()
  return Number.isNaN(ms) ? undefined : ms
}
