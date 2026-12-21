import { base64url } from '@owf/identity-common'
import { deflate, deflateRaw, gzip, Inflate, ungzip } from 'pako'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { BitstringStatusList, BitstringStatusListError, BitstringStatusListValidationError } from '../index'

// W3C Bitstring Status List v1.0 section 2.2, Example 3: 131,072 statuses of 0
const SPEC_ENCODED_LIST = 'uH4sIAAAAAAAAA-3BMQEAAADCoPVPbQwfoAAAAAAAAAAAAAAAAAAAAIC3AYbSVKsAQAAA'

const MiB = 1024 * 1024

afterEach(() => {
  vi.restoreAllMocks()
})

/** Counts the bytes that every `Inflate` passes to its `onData` handler */
function countExpandedBytes() {
  const expanded = { bytes: 0 }
  const push = Inflate.prototype.push
  vi.spyOn(Inflate.prototype, 'push').mockImplementation(function (this: Inflate, ...args) {
    const onData = this.onData
    this.onData = (chunk) => {
      expanded.bytes += chunk.length
      onData.call(this, chunk)
    }
    return push.apply(this, args)
  })
  return expanded
}

/** The `encodedList` of `bitstring`, padded with zeros to 16KB */
function encodedListOf(bytes: number[], length = 16 * 1024): string {
  const bitstring = new Uint8Array(length)
  bitstring.set(bytes)
  return `u${base64url.encode(gzip(bitstring))}`
}

/** The bitstring of an `encodedList` */
function bitstringOf(encodedList: string): Uint8Array {
  return ungzip(base64url.decode(encodedList.slice(1)))
}

function decodeIssue(encodedList: string, options?: Parameters<typeof BitstringStatusList.fromEncodedList>[1]) {
  try {
    BitstringStatusList.fromEncodedList(encodedList, options)
  } catch (error) {
    expect(error).toBeInstanceOf(BitstringStatusListValidationError)
    const [issue, ...rest] = (error as BitstringStatusListValidationError).issues
    expect(rest).toEqual([])
    return issue
  }
  throw new Error('Expected the encodedList to be rejected')
}

describe('BitstringStatusList', () => {
  it('reads the encodedList of the example of section 2.2: 131,072 statuses of 0', () => {
    const statusList = BitstringStatusList.fromEncodedList(SPEC_ENCODED_LIST)

    expect(statusList.numberOfEntries).toBe(131_072)
    expect(statusList.statusSize).toBe(1)
    // 94567 is the statusListIndex of the example credential of Appendix A.1
    for (const index of [0, 94_567, 131_071]) expect(statusList.getStatus(index)).toBe(0)
    expect(() => statusList.getStatus(131_072)).toThrow(
      new BitstringStatusListError('Index out of range: 131072 is not an index of a list of 131072 entries')
    )
  })

  it('creates a list of 131,072 statuses of 0 by default, which reads back as the example of section 2.2', () => {
    const statusList = BitstringStatusList.create()

    expect(statusList.numberOfEntries).toBe(131_072)
    expect(statusList.statusSize).toBe(1)
    expect(bitstringOf(statusList.toEncodedList())).toEqual(bitstringOf(SPEC_ENCODED_LIST))
  })

  // Sections 2.2 and 7.1: index 0 is the left-most bit of the bitstring
  it('puts index 0 at the left-most bit', () => {
    const statusList = BitstringStatusList.create()
    statusList.setStatus(0, 1)
    statusList.setStatus(9, 1)
    statusList.setStatus(131_071, 1)

    const bitstring = bitstringOf(statusList.toEncodedList())
    expect(bitstring.length).toBe(16 * 1024)
    expect([bitstring[0], bitstring[1], bitstring[16 * 1024 - 1]]).toEqual([0b1000_0000, 0b0100_0000, 0b0000_0001])

    const read = BitstringStatusList.fromEncodedList(encodedListOf([0b1010_0000]))
    expect([0, 1, 2, 3].map((index) => read.getStatus(index))).toEqual([1, 0, 1, 0])
  })

  it('reads a status of more than 1 bit from left to right, its first bit being the most significant', () => {
    const statusList = BitstringStatusList.fromEncodedList(encodedListOf([0b01_10_11_00]), { statusSize: 2 })

    expect(statusList.numberOfEntries).toBe(65_536)
    expect([0, 1, 2, 3, 4].map((index) => statusList.getStatus(index))).toEqual([1, 2, 3, 0, 0])
  })

  it('reads and writes a status that spans two bytes', () => {
    const statusList = BitstringStatusList.create({ statusSize: 3 })
    statusList.setStatus(2, 0b101)

    // Index 2 takes bits 6, 7 and 8
    expect(bitstringOf(statusList.toEncodedList()).slice(0, 2)).toEqual(new Uint8Array([0b0000_0010, 0b1000_0000]))
    expect([1, 2, 3].map((index) => statusList.getStatus(index))).toEqual([0, 0b101, 0])
    statusList.setStatus(2, 0b010)
    expect(bitstringOf(statusList.toEncodedList()).slice(0, 2)).toEqual(new Uint8Array([0b0000_0001, 0b0000_0000]))
  })

  it('changes only the status it sets', () => {
    const statusList = BitstringStatusList.create({ statusSize: 4 })
    for (let index = 0; index < 8; index++) statusList.setStatus(index, 15)
    statusList.setStatus(3, 0b0110)

    const read = BitstringStatusList.fromEncodedList(statusList.toEncodedList(), { statusSize: 4 })
    expect([0, 1, 2, 3, 4, 5, 6, 7, 8].map((index) => read.getStatus(index))).toEqual([
      15, 15, 15, 6, 15, 15, 15, 15, 0,
    ])
  })

  it('counts the entries that fit in the bitstring', () => {
    // 131,073 bits take 16,385 bytes, which hold 43,693 entries of 3 bits
    expect(BitstringStatusList.create({ numberOfEntries: 43_691, statusSize: 3 }).numberOfEntries).toBe(43_693)
    expect(BitstringStatusList.fromEncodedList(encodedListOf([], 3), { statusSize: 5 }).numberOfEntries).toBe(4)
  })

  describe('create', () => {
    // Sections 2.2 and 3.3: the bitstring is at least 16KB
    it('creates a bitstring of at least 16KB', () => {
      expect(BitstringStatusList.create({ numberOfEntries: 65_536, statusSize: 2 }).numberOfEntries).toBe(65_536)
      expect(() => BitstringStatusList.create({ numberOfEntries: 65_535, statusSize: 2 })).toThrow(
        new BitstringStatusListError(
          'The bitstring must be at least 16KB (131072 bits), but 65535 entries of 2 bits are not'
        )
      )
    })

    it.each([131_072.5, Number.NaN, Number.POSITIVE_INFINITY])('rejects a numberOfEntries of %s', (numberOfEntries) => {
      expect(() => BitstringStatusList.create({ numberOfEntries })).toThrow(
        new BitstringStatusListError(`numberOfEntries must be an integer, but is ${numberOfEntries}`)
      )
    })

    it.each([0, 1.5, 54, Number.NaN])('rejects a statusSize of %s', (statusSize) => {
      expect(() => BitstringStatusList.create({ statusSize })).toThrow(
        new BitstringStatusListError(`statusSize must be an integer from 1 to 53, but is ${statusSize}`)
      )
    })
  })

  describe('getStatus and setStatus', () => {
    it.each([-1, 1.5, Number.NaN, 131_072])('reject the index %s', (index) => {
      const statusList = BitstringStatusList.create()

      expect(() => statusList.getStatus(index)).toThrow(BitstringStatusListError)
      expect(() => statusList.setStatus(index, 1)).toThrow(BitstringStatusListError)
    })

    it.each([-1, 0.5, 4])('setStatus rejects the status %s for a statusSize of 2', (status) => {
      const statusList = BitstringStatusList.create({ statusSize: 2 })

      expect(() => statusList.setStatus(0, status)).toThrow(
        new BitstringStatusListError(
          `The status must be an integer from 0 to 3 for a statusSize of 2, but is ${status}`
        )
      )
      expect(statusList.getStatus(0)).toBe(0)
    })

    it('reads and writes a status of 53 bits', () => {
      const statusList = BitstringStatusList.create({ statusSize: 53 })
      statusList.setStatus(1, Number.MAX_SAFE_INTEGER)
      statusList.setStatus(2, 2 ** 52)

      const read = BitstringStatusList.fromEncodedList(statusList.toEncodedList(), { statusSize: 53 })
      expect([0, 1, 2, 3].map((index) => read.getStatus(index))).toEqual([0, Number.MAX_SAFE_INTEGER, 2 ** 52, 0])
    })
  })

  // Section 3.4: the encodedList is multibase base64url without padding, of GZIP-compressed data (RFC 1952)
  describe('fromEncodedList', () => {
    const bitstring = new Uint8Array(16 * 1024)

    it.each([
      ['without the multibase prefix', SPEC_ENCODED_LIST.slice(1)],
      ['with the multibase prefix of base64url with padding', `U${SPEC_ENCODED_LIST.slice(1)}`],
      ['with base64 characters', SPEC_ENCODED_LIST.replace('-', '+')],
      ['with padding', `${SPEC_ENCODED_LIST}==`],
      ['of a ZLIB stream', `u${base64url.encode(deflate(bitstring))}`],
      ['of a raw DEFLATE stream', `u${base64url.encode(deflateRaw(bitstring))}`],
      ['of GZIP data that is cut off', `u${base64url.encode(gzip(bitstring).slice(0, -4))}`],
      ['empty', ''],
      ['of no data', 'u'],
    ])('rejects an encodedList %s', (_, encodedList) => {
      expect(decodeIssue(encodedList)).toMatchObject({ code: 'invalid_encoded_list', path: [] })
    })

    it('rejects bytes after the end of the GZIP data', () => {
      const compressed = gzip(bitstring)

      expect(decodeIssue(`u${base64url.encode(new Uint8Array([...compressed, 0, 0]))}`)).toMatchObject({
        code: 'invalid_encoded_list',
        message: 'The encodedList has 2 bytes after the end of its GZIP data',
      })
      expect(decodeIssue(`u${base64url.encode(new Uint8Array([...compressed, 1, 2]))}`)).toMatchObject({
        code: 'invalid_encoded_list',
      })
    })

    // RFC 1952 section 2.2: a gzip file is a series of members
    it('reads GZIP data of more than one member', () => {
      const first = new Uint8Array(8 * 1024).fill(0b1000_0000)
      const second = new Uint8Array(8 * 1024).fill(0b0000_0001)
      const encodedList = `u${base64url.encode(new Uint8Array([...gzip(first), ...gzip(second)]))}`

      const statusList = BitstringStatusList.fromEncodedList(encodedList)
      expect(statusList.numberOfEntries).toBe(131_072)
      expect([0, 7, 65_536, 65_543].map((index) => statusList.getStatus(index))).toEqual([1, 0, 0, 1])
    })

    // A small encodedList can expand to a bitstring large enough to exhaust the memory of whoever reads it
    it('stops expanding a bitstring larger than 16 MiB, without expanding the rest of it', () => {
      const encodedList = `u${base64url.encode(gzip(new Uint8Array(64 * MiB), { level: 9 }))}`
      expect(encodedList.length).toBeLessThan(128 * 1024)
      const expanded = countExpandedBytes()

      expect(decodeIssue(encodedList)).toMatchObject({
        code: 'invalid_encoded_list',
        message: 'The bitstring is larger than the maximum of 16777216 bytes',
      })
      // pako expands in chunks of 64 KiB, so the limit is exceeded by one chunk at most
      expect(expanded.bytes).toBeGreaterThan(16 * MiB)
      expect(expanded.bytes).toBeLessThanOrEqual(16 * MiB + 64 * 1024)
    })

    it('reads a bitstring of maxDecompressedBytes, and rejects one of a byte more', () => {
      const options = { maxDecompressedBytes: 16 * 1024 }

      expect(BitstringStatusList.fromEncodedList(SPEC_ENCODED_LIST, options).numberOfEntries).toBe(131_072)
      expect(decodeIssue(encodedListOf([], 16 * 1024 + 1), options)).toMatchObject({
        code: 'invalid_encoded_list',
        message: 'The bitstring is larger than the maximum of 16384 bytes',
      })
    })

    // With one of another type, the bitstring would expand without a limit
    it.each([Number.NaN, -1, 'abc', {}, null])('rejects a maxDecompressedBytes of %s', (maxDecompressedBytes) => {
      expect(() =>
        BitstringStatusList.fromEncodedList(SPEC_ENCODED_LIST, { maxDecompressedBytes: maxDecompressedBytes as number })
      ).toThrow(
        new BitstringStatusListError(
          `maxDecompressedBytes must be a number of 0 or more, but is ${maxDecompressedBytes}`
        )
      )
    })

    it('rejects a statusSize that is not an integer from 1 to 53', () => {
      expect(() => BitstringStatusList.fromEncodedList(SPEC_ENCODED_LIST, { statusSize: 0 })).toThrow(
        BitstringStatusListError
      )
    })
  })
})
