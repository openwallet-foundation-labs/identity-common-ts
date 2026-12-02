import { expect, suite, test } from 'vitest'
import { StatusListCbor } from '../../cbor/status-list-cbor'
import { StatusList } from '../../status-list'

suite('StatusListCbor', () => {
  test('encode/decode from status list', () => {
    const statusList = new StatusList(new Array(10).fill(0), 4, 'https://example.com/aggregate')
    statusList.setStatus(0, 1)
    statusList.setStatus(5, 1)

    const statusListCbor = StatusListCbor.create({
      statusList,
    })

    const encoded = statusListCbor.encode()
    const fromEncoded = StatusListCbor.decode(encoded)

    expect(fromEncoded).toMatchObject(statusListCbor)
  })

  test('encode/decode from status list parts', () => {
    const statusListCbor = StatusListCbor.create({
      bits: 8,
      list: [0, 0, 0],
      aggregationUri: 'https://example.com/aggregate',
    })

    const sl = new StatusList([0, 0, 0], 8, 'foo')
    const decompressed = StatusList.decompressStatusListFromBytes(
      sl.compressStatusListToBytes(),
      sl.getBitsPerStatus(),
      sl.aggregationUri
    )
    expect(decompressed.statusList).toEqual(sl.statusList)
    // The statuses are in a private field, which an equality of the two lists does not compare
    expect(decompressed.encodeStatusListIntoByteArray()).toEqual(sl.encodeStatusListIntoByteArray())
    expect(decompressed.getBitsPerStatus()).toBe(sl.getBitsPerStatus())
    expect(decompressed.aggregationUri).toBe(sl.aggregationUri)

    const encoded = statusListCbor.encode()
    const fromEncoded = StatusListCbor.decode(encoded)

    expect(fromEncoded).toMatchObject(statusListCbor)
  })

  test('encode/decode from status list compressed', () => {
    const statusListCbor = StatusListCbor.create({
      bits: 1,
      list: new Uint8Array([120, 218, 83, 100, 0, 0, 0, 68, 0, 34]),
      aggregationUri: 'https://example.com/aggregate',
    })

    const encoded = statusListCbor.encode()
    const fromEncoded = StatusListCbor.decode(encoded)

    expect(fromEncoded).toMatchObject(statusListCbor)
  })
})
