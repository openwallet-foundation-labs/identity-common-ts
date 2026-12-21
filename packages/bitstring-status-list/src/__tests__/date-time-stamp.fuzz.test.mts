import { test } from '@fast-check/vitest'
import * as fc from 'fast-check'
import { describe, expect } from 'vitest'
import { dateTimeStampToMs } from '../date-time-stamp'

// Years of 4 digits, which toISOString writes without a sign, with a day to spare for an offset
const date = fc.date({
  min: new Date('0000-01-02T00:00:00Z'),
  max: new Date('9999-12-30T23:59:59.999Z'),
  noInvalidDate: true,
})

const pad = (value: number) => String(value).padStart(2, '0')

describe('dateTimeStamp fuzzing', () => {
  test.prop([date])('reads the time of a date and time in UTC', (value) => {
    expect(dateTimeStampToMs(value.toISOString())).toBe(value.getTime())
  })

  // XML Schema 1.1 Part 2 section 3.3.7: an offset of at most 14 hours
  test.prop([date, fc.integer({ min: -14 * 60, max: 14 * 60 })])(
    'reads the same time with any offset',
    (value, offset) => {
      const local = new Date(value.getTime() + offset * 60_000).toISOString().slice(0, -1)
      const sign = offset < 0 ? '-' : '+'
      const suffix = `${sign}${pad(Math.floor(Math.abs(offset) / 60))}:${pad(Math.abs(offset) % 60)}`
      expect(dateTimeStampToMs(`${local}${suffix}`)).toBe(value.getTime())
    }
  )

  test.prop([fc.oneof(fc.string(), fc.string({ unit: fc.constantFrom(...'0123456789-:.+TZ') }))])(
    'returns a finite time or undefined for any string',
    (value) => {
      const ms = dateTimeStampToMs(value)
      expect(ms === undefined || Number.isFinite(ms)).toBe(true)
    }
  )
})
