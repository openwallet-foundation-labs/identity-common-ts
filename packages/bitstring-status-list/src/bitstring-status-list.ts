import { base64url, concatBytes, ValidationIssues } from '@owf/identity-common'
import { gzip, Inflate, type ZStream } from 'pako'
import {
  BITSTRING_STATUS_LIST_VALIDATION_CODES,
  BitstringStatusListError,
  type BitstringStatusListValidationCode,
  type BitstringStatusListValidationContexts,
  BitstringStatusListValidationError,
} from './bitstring-status-list-error'

// The multibase prefix of base64url without padding
const MULTIBASE_BASE64URL_PREFIX = 'u'

/** Sections 2.2 and 3.3: the bitstring is at least 16KB, which is 131,072 bits */
const MINIMUM_BITSTRING_BITS = 131_072

/**
 * The default maximum size of an expanded bitstring: 134,217,728 entries of 1 bit. A small `encodedList` can expand to
 * a bitstring large enough to exhaust the memory of whoever reads it.
 */
const DEFAULT_MAX_DECOMPRESSED_BYTES = 16 * 1024 * 1024

/** Options to create a {@link BitstringStatusList} */
export interface CreateBitstringStatusListOptions {
  /**
   * The number of entries, 131,072 by default. A verifier by default requires at least 131,072 entries (section 3.2),
   * and the bitstring must be at least 16KB (section 2.2).
   */
  numberOfEntries?: number
  /** The size of a status in bits, from 1 to 53. 1 by default */
  statusSize?: number
}

/** Options to read a {@link BitstringStatusList} from its `encodedList` */
export interface DecodeBitstringStatusListOptions {
  /** The size of a status in bits, from 1 to 53: the `statusSize` of the entry to read. 1 by default */
  statusSize?: number
  /**
   * The maximum size in bytes the bitstring may expand to, 16 MiB by default. Expanding stops with an error once the
   * bitstring is larger.
   */
  maxDecompressedBytes?: number
}

// A status of up to 53 bits is a safe integer
function assertStatusSize(statusSize: number): void {
  if (!Number.isInteger(statusSize) || statusSize < 1 || statusSize > 53) {
    throw new BitstringStatusListError(`statusSize must be an integer from 1 to 53, but is ${statusSize}`)
  }
}

/** Expand `compressed`, which must be GZIP (RFC 1952), but stop with an error once the output exceeds `maxBytes`. */
function gunzipAtMost(compressed: Uint8Array, maxBytes: number): Uint8Array {
  // pako also inflates a ZLIB stream unless `windowBits` is set: 16 + 15 is GZIP only
  const inflator = new Inflate({ windowBits: 31 })
  let stream: ZStream | undefined
  inflator.onStart = (strm) => {
    stream = strm
  }
  const chunks: Uint8Array[] = []
  let length = 0
  inflator.onData = (chunk) => {
    length += chunk.length
    if (length > maxBytes) {
      throw new BitstringStatusListError(`The bitstring is larger than the maximum of ${maxBytes} bytes`)
    }
    chunks.push(chunk)
  }
  inflator.push(compressed, true)
  if (inflator.err) throw new BitstringStatusListError(`The bitstring could not be expanded: ${inflator.msg}`)
  // pako expands each GZIP member in turn, but stops at a 0 byte after one and ignores what follows it
  if (stream?.avail_in) {
    throw new BitstringStatusListError(`The encodedList has ${stream.avail_in} bytes after the end of its GZIP data`)
  }
  return concatBytes(...chunks)
}

// Sections 2.2 and 7.1: index 0 is the left-most bit, so the bits of a byte are counted from its most significant
// bit. The bits of a status are read from left to right, so its first bit is its most significant bit.
function readStatus(bitstring: Uint8Array, index: number, statusSize: number): number {
  let status = 0
  for (let bit = index * statusSize; bit < (index + 1) * statusSize; bit++) {
    status = status * 2 + ((bitstring[Math.floor(bit / 8)] >> (7 - (bit % 8))) & 1)
  }
  return status
}

function writeStatus(bitstring: Uint8Array, index: number, statusSize: number, status: number): void {
  let remaining = status
  for (let bit = (index + 1) * statusSize - 1; bit >= index * statusSize; bit--) {
    const byteIndex = Math.floor(bit / 8)
    const mask = 1 << (7 - (bit % 8))
    bitstring[byteIndex] = remaining % 2 ? bitstring[byteIndex] | mask : bitstring[byteIndex] & ~mask
    remaining = Math.floor(remaining / 2)
  }
}

/**
 * A Bitstring Status List: a bitstring of entries of `statusSize` bits, the status at an index being that of the
 * credentials whose `statusListIndex` is that index (W3C Bitstring Status List v1.0).
 */
export class BitstringStatusList {
  #bitstring: Uint8Array
  /** The size of a status in bits */
  public readonly statusSize: number

  private constructor(bitstring: Uint8Array, statusSize: number) {
    this.#bitstring = bitstring
    this.statusSize = statusSize
  }

  /**
   * Create a status list in which every status is 0, as the Bitstring Generation Algorithm starts (section 3.3).
   *
   * @throws BitstringStatusListError if `statusSize` is not an integer from 1 to 53, or `numberOfEntries` is not an
   *   integer or gives a bitstring smaller than 16KB.
   */
  static create({
    numberOfEntries = MINIMUM_BITSTRING_BITS,
    statusSize = 1,
  }: CreateBitstringStatusListOptions = {}): BitstringStatusList {
    assertStatusSize(statusSize)
    if (!Number.isSafeInteger(numberOfEntries)) {
      throw new BitstringStatusListError(`numberOfEntries must be an integer, but is ${numberOfEntries}`)
    }
    if (numberOfEntries * statusSize < MINIMUM_BITSTRING_BITS) {
      throw new BitstringStatusListError(
        `The bitstring must be at least 16KB (${MINIMUM_BITSTRING_BITS} bits), but ${numberOfEntries} entries of ${statusSize} bits are not`
      )
    }
    return new BitstringStatusList(new Uint8Array(Math.ceil((numberOfEntries * statusSize) / 8)), statusSize)
  }

  /**
   * Read a status list from the `encodedList` of its credential subject, with the Bitstring Expansion Algorithm
   * (section 3.4): multibase base64url without padding, of GZIP-compressed data.
   *
   * @throws BitstringStatusListError if `statusSize` is not an integer from 1 to 53, or `maxDecompressedBytes` is not
   *   a number of 0 or more.
   * @throws BitstringStatusListValidationError with an `invalid_encoded_list` issue if `encodedList` is not such an
   *   encoding, or expands to more than `maxDecompressedBytes`, 16 MiB by default.
   */
  static fromEncodedList(
    encodedList: string,
    { statusSize = 1, maxDecompressedBytes = DEFAULT_MAX_DECOMPRESSED_BYTES }: DecodeBitstringStatusListOptions = {}
  ): BitstringStatusList {
    assertStatusSize(statusSize)
    // With NaN or a value of another type, the bitstring would expand without a limit
    if (typeof maxDecompressedBytes !== 'number' || !(maxDecompressedBytes >= 0)) {
      throw new BitstringStatusListError(
        `maxDecompressedBytes must be a number of 0 or more, but is ${maxDecompressedBytes}`
      )
    }

    try {
      if (!encodedList.startsWith(MULTIBASE_BASE64URL_PREFIX)) {
        throw new BitstringStatusListError(
          `The encodedList must start with '${MULTIBASE_BASE64URL_PREFIX}', the multibase prefix of base64url without padding`
        )
      }
      const compressed = base64url.decode(encodedList.slice(MULTIBASE_BASE64URL_PREFIX.length))
      return new BitstringStatusList(gunzipAtMost(compressed, maxDecompressedBytes), statusSize)
    } catch (error) {
      const issues = new ValidationIssues<BitstringStatusListValidationCode, BitstringStatusListValidationContexts>()
      issues.add({
        code: BITSTRING_STATUS_LIST_VALIDATION_CODES.INVALID_ENCODED_LIST,
        message: error instanceof Error ? error.message : String(error),
      })
      throw new BitstringStatusListValidationError('The encodedList cannot be decoded', { issues: issues.issues })
    }
  }

  /** The number of entries: the length of the bitstring in bits divided by `statusSize`, rounded down */
  get numberOfEntries(): number {
    return Math.floor((this.#bitstring.length * 8) / this.statusSize)
  }

  /**
   * The status at `index`.
   *
   * @throws BitstringStatusListError if `index` is not an index of the list.
   */
  getStatus(index: number): number {
    this.assertIndex(index)
    return readStatus(this.#bitstring, index, this.statusSize)
  }

  /**
   * Set the status at `index`.
   *
   * @throws BitstringStatusListError if `index` is not an index of the list, or `status` is not an integer from 0 to
   *   2^statusSize - 1.
   */
  setStatus(index: number, status: number): void {
    this.assertIndex(index)
    if (!Number.isSafeInteger(status) || status < 0 || status >= 2 ** this.statusSize) {
      throw new BitstringStatusListError(
        `The status must be an integer from 0 to ${2 ** this.statusSize - 1} for a statusSize of ${this.statusSize}, but is ${status}`
      )
    }
    writeStatus(this.#bitstring, index, this.statusSize, status)
  }

  /**
   * The `encodedList` of the status list: the bitstring GZIP-compressed and encoded as multibase base64url without
   * padding, as the Bitstring Generation Algorithm ends (section 3.3).
   */
  toEncodedList(): string {
    return `${MULTIBASE_BASE64URL_PREFIX}${base64url.encode(gzip(this.#bitstring, { level: 9 }))}`
  }

  private assertIndex(index: number): void {
    if (!Number.isSafeInteger(index) || index < 0 || index >= this.numberOfEntries) {
      throw new BitstringStatusListError(
        `Index out of range: ${index} is not an index of a list of ${this.numberOfEntries} entries`
      )
    }
  }
}
