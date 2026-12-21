import { describe, expect, it } from 'vitest'
import { dateTimeStampToMs } from '../date-time-stamp'

const TIME = Date.UTC(2021, 3, 5, 14, 27, 40)

// XML Schema 1.1 Part 2 section 3.3.8 dateTimeStamp, as VCDM 2.0 section 4.9 requires for validFrom and validUntil
describe('dateTimeStampToMs', () => {
  it.each([
    ['2021-04-05T14:27:40Z', TIME],
    ['2021-04-05T14:27:40.123Z', TIME + 123],
    ['2021-04-05T14:27:40.1239999Z', TIME + 123],
    ['2021-04-05T16:27:40+02:00', TIME],
    ['2021-04-05T14:27:40-00:00', TIME],
    // Section 3.3.7: an offset of at most 14 hours
    ['2021-04-06T04:27:40+14:00', TIME],
    ['2021-04-05T00:27:40-14:00', TIME],
    // Section 3.3.7: 24:00:00 is the end of the day, which is the start of the next one
    ['2026-12-31T24:00:00Z', Date.UTC(2027, 0, 1)],
    ['2026-12-31T24:00:00.000Z', Date.UTC(2027, 0, 1)],
    ['2024-02-29T00:00:00Z', Date.UTC(2024, 1, 29)],
    ['2000-02-29T00:00:00Z', Date.UTC(2000, 1, 29)],
    // Years of more than 4 digits, before year 1, and below 100, which Date.UTC reads as 1900 to 1999
    ['10000-01-01T00:00:00Z', Date.parse('+010000-01-01T00:00:00Z')],
    ['0000-01-01T00:00:00Z', Date.parse('0000-01-01T00:00:00Z')],
    ['-0001-01-01T00:00:00Z', Date.parse('-000001-01-01T00:00:00Z')],
    ['0099-12-31T23:59:59Z', Date.parse('0099-12-31T23:59:59Z')],
  ])('reads %s', (value, ms) => {
    expect(dateTimeStampToMs(value)).toBe(ms)
  })

  it.each([
    ['a date', '2021-04-05'],
    ['a date and time without a time zone', '2021-04-05T14:27:40'],
    ['a time without seconds', '2021-04-05T14:27Z'],
    ['a space for the T', '2021-04-05 14:27:40Z'],
    ['a lowercase t', '2021-04-05t14:27:40Z'],
    ['a lowercase z', '2021-04-05T14:27:40z'],
    ['a fraction without digits', '2021-04-05T14:27:40.Z'],
    ['a leap second', '2016-12-31T23:59:60Z'],
    ['February 29 of a year that is not a leap year', '2023-02-29T00:00:00Z'],
    ['February 29 of 1900', '1900-02-29T00:00:00Z'],
    ['April 31', '2021-04-31T00:00:00Z'],
    ['the month 0', '2021-00-01T00:00:00Z'],
    ['the month 13', '2021-13-01T00:00:00Z'],
    ['the day 0', '2021-04-00T00:00:00Z'],
    ['the hour 24 with a second', '2021-04-05T24:00:01Z'],
    ['the hour 24 with a fraction', '2021-04-05T24:00:00.5Z'],
    ['the hour 25', '2021-04-05T25:00:00Z'],
    ['the minute 60', '2021-04-05T14:60:00Z'],
    ['an offset of more than 14 hours', '2021-04-05T14:27:40+14:01'],
    ['an offset of 23:59, which RFC 3339 allows', '2021-04-05T14:27:40-23:59'],
    ['an offset of 60 minutes', '2021-04-05T14:27:40+01:60'],
    ['an offset without a colon', '2021-04-05T14:27:40+0200'],
    ['a year of 3 digits', '021-04-05T14:27:40Z'],
    ['a year of more than 4 digits with a leading zero', '02021-04-05T14:27:40Z'],
    ['a year with a plus sign', '+2021-04-05T14:27:40Z'],
    ['a time a Date cannot hold', '275760-09-13T00:00:01Z'],
    ['a leading space', ' 2021-04-05T14:27:40Z'],
    ['a trailing line break', '2021-04-05T14:27:40Z\n'],
  ])('rejects %s', (_, value) => {
    expect(dateTimeStampToMs(value)).toBeUndefined()
  })
})
