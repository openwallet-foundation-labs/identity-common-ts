import { describe, expect, it, test } from 'vitest'
import { StatusList } from '../status-list'
import { StatusListError } from '../status-list-error'
import type { BitsPerStatus } from '../types'
import { StatusType } from '../types'
import { statusListIssue } from './context'

const statusOutOfRange = (index: number) => statusListIssue('invalid_argument', { argument: 'status' }, [index])

describe('StatusList', () => {
  const listLength = 10000

  it('test from the example with 1 bit status', () => {
    const status: number[] = []
    status[0] = 1
    status[1] = 0
    status[2] = 0
    status[3] = 1
    status[4] = 1
    status[5] = 1
    status[6] = 0
    status[7] = 1
    status[8] = 1
    status[9] = 1
    status[10] = 0
    status[11] = 0
    status[12] = 0
    status[13] = 1
    status[14] = 0
    status[15] = 1
    const manager = new StatusList(status, 1)
    const compressed = manager.compressStatusListToBytes()
    const list = StatusList.decompressStatusListFromBytes(compressed, 1)
    for (let i = 0; i < status.length; i++) {
      expect(list.getStatus(i)).toBe(status[i])
    }

    expect(list.statusList).toEqual(status)
  })

  it('test from the example with 2 bit status', () => {
    const status: number[] = []
    status[0] = 1
    status[1] = 2
    status[2] = 0
    status[3] = 3
    status[4] = 0
    status[5] = 1
    status[6] = 0
    status[7] = 1
    status[8] = 1
    status[9] = 2
    status[10] = 3
    status[11] = 3
    const manager = new StatusList(status, 2)
    const compressed = manager.compressStatusListToBytes()
    const l = StatusList.decompressStatusListFromBytes(compressed, 2)
    for (let i = 0; i < status.length; i++) {
      expect(l.getStatus(i)).toBe(status[i])
    }
  })

  describe.each([[1 as BitsPerStatus], [2 as BitsPerStatus], [4 as BitsPerStatus], [8 as BitsPerStatus]])(
    'with %i bitsPerStatus',
    (bitsPerStatus) => {
      let manager: StatusList

      function createList(length: number, bitsPerStatus: BitsPerStatus): number[] {
        const list: number[] = []
        for (let i = 0; i < length; i++) {
          list.push(Math.floor(Math.random() * 2 ** bitsPerStatus))
        }
        return list
      }

      it('should pass an incorrect list with wrong entries', () => {
        expect(() => {
          new StatusList([2 ** bitsPerStatus + 1], bitsPerStatus)
        }).toThrowError()
      })

      it('should compress and decompress status list correctly', () => {
        const statusList = createList(listLength, bitsPerStatus)
        manager = new StatusList(statusList, bitsPerStatus)
        const compressed = manager.compressStatusListToBytes()
        const decoded = StatusList.decompressStatusListFromBytes(compressed, bitsPerStatus)
        checkIfEqual(decoded, statusList)
      })

      it('should return the bitsPerStatus value', () => {
        const statusList = createList(listLength, bitsPerStatus as BitsPerStatus)
        manager = new StatusList(statusList, bitsPerStatus as BitsPerStatus)
        expect(manager.getBitsPerStatus()).toBe(bitsPerStatus)
      })

      it('getStatus returns the correct status', () => {
        const statusList = createList(listLength, bitsPerStatus as BitsPerStatus)
        manager = new StatusList(statusList, bitsPerStatus as BitsPerStatus)

        for (let i = 0; i < statusList.length; i++) {
          expect(manager.getStatus(i)).toBe(statusList[i])
        }
      })

      it('setStatus sets the correct status', () => {
        const statusList = createList(listLength, bitsPerStatus as BitsPerStatus)
        manager = new StatusList(statusList, bitsPerStatus as BitsPerStatus)

        const newValue = Math.floor(Math.random() * 2 ** bitsPerStatus)
        manager.setStatus(0, newValue)
        expect(manager.getStatus(0)).toBe(newValue)
      })

      it('getStatus throws an error for out of bounds index', () => {
        const statusList = createList(listLength, bitsPerStatus as BitsPerStatus)
        manager = new StatusList(statusList, bitsPerStatus as BitsPerStatus)

        expect(() => manager.getStatus(-1)).toThrow(
          statusListIssue('index_out_of_range', { idx: -1, totalStatuses: listLength })
        )
        expect(() => manager.getStatus(listLength)).toThrow(
          statusListIssue('index_out_of_range', { idx: listLength, totalStatuses: listLength })
        )
        expect(() => manager.getStatus(1.5)).toThrow(statusListIssue('index_out_of_range'))
        expect(() => manager.getStatus(Number.NaN)).toThrow(statusListIssue('index_out_of_range'))
      })

      it('setStatus throws an error for out of bounds index', () => {
        const statusList = createList(listLength, bitsPerStatus as BitsPerStatus)
        manager = new StatusList(statusList, bitsPerStatus as BitsPerStatus)

        expect(() => manager.setStatus(-1, 5)).toThrow(statusListIssue('index_out_of_range'))
        expect(() => manager.setStatus(listLength, 6)).toThrow(statusListIssue('index_out_of_range'))
      })

      it('decompressStatusListFromBytes throws an error when decompression fails', () => {
        expect(() => StatusList.decompressStatusListFromBytes(new Uint8Array([0, 1, 2, 3]), bitsPerStatus)).toThrow(
          statusListIssue('invalid_status_list')
        )
      })

      test('encodeStatusList covers remaining bits in last byte', () => {
        const totalStatuses = 10
        const statusList = Array(totalStatuses).fill(0)
        const manager = new StatusList(statusList, 1)
        const compressed = manager.compressStatusListToBytes()
        const decoded = StatusList.decompressStatusListFromBytes(compressed, 1)
        checkIfEqual(decoded, statusList)
      })

      function checkIfEqual(statusList1: StatusList, rawStatusList: number[]) {
        for (let i = 0; i < rawStatusList.length; i++) {
          expect(statusList1.getStatus(i)).toBe(rawStatusList[i])
        }
      }

      describe('constructor', () => {
        test.each<[number]>([[3], [5], [6], [7], [9], [10]])(
          'throws an error for invalid bitsPerStatus value (%i)',
          (bps) => {
            expect(() => {
              new StatusList([], bps as BitsPerStatus)
            }).toThrow(statusListIssue('invalid_argument', { argument: 'bitsPerStatus' }))
          }
        )

        test.each<[BitsPerStatus]>([[1], [2], [4], [8]])(
          'does not throw an error for valid bitsPerStatus value (%i)',
          (bps) => {
            expect(() => {
              new StatusList([], bps)
            }).not.toThrow()
          }
        )
      })
    }
  )

  describe('StatusListError', () => {
    it('should create error with message', () => {
      const err = new StatusListError('test error')
      expect(err.message).toBe('test error')
      expect(err.name).toBe('StatusListError')
    })

    it('should create error with details', () => {
      const err = new StatusListError('test error', { details: { code: 42 } })
      expect(err.details).toEqual({ code: 42 })
      expect(err.getFullMessage()).toContain('42')
    })
  })

  describe('StatusTypes', () => {
    it('should have correct status type values per spec', () => {
      expect(StatusType.Valid).toBe(0x00)
      expect(StatusType.Invalid).toBe(0x01)
      expect(StatusType.Suspended).toBe(0x02)
      expect(StatusType.ApplicationSpecific3).toBe(0x03)
    })
  })

  describe('Spec compliance - byte encoding', () => {
    it('should match spec example for 1-bit status list', () => {
      const statuses = new Array(16).fill(0)
      statuses[0] = 1
      statuses[3] = 1
      statuses[4] = 1
      statuses[5] = 1
      statuses[7] = 1
      statuses[8] = 1
      statuses[9] = 1
      statuses[13] = 1
      statuses[15] = 1

      const list = new StatusList(statuses, 1)
      const encoded = list.encodeStatusListIntoByteArray()

      expect(encoded[0]).toBe(0xb9)
      expect(encoded[1]).toBe(0xa3)
    })

    // Token Status List draft 16 § 4.1: the example with 2 bits per status
    it('should match spec example for 2-bit status list', () => {
      const list = new StatusList([1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3], 2)

      expect(list.encodeStatusListIntoByteArray()).toEqual(new Uint8Array([0xc9, 0x44, 0xf9]))
    })

    it('encodes a list that does not fill its last byte', () => {
      const list = new StatusList([1, 0, 1], 1)

      expect(list.encodeStatusListIntoByteArray()).toEqual(new Uint8Array([0b101]))
      expect(list.totalStatuses).toBe(3)
      expect(list.statusList).toEqual([1, 0, 1])
    })
  })
})

describe('status values', () => {
  it('rejects the values from the bug report instead of corrupting neighbouring entries', () => {
    expect(() => new StatusList([0, 0, 2, 0, 0, 1, 0, 1], 1)).toThrow(statusOutOfRange(2))
    expect(() => new StatusList([4, 0, 0, 0], 2)).toThrow(statusOutOfRange(0))
  })

  it.each([1, 2, 4, 8] as BitsPerStatus[])('accepts 2^%i - 1 and rejects 2^bits', (bitsPerStatus) => {
    const max = 2 ** bitsPerStatus - 1
    expect(() => new StatusList([0, max], bitsPerStatus)).not.toThrow()
    expect(() => new StatusList([0, max + 1], bitsPerStatus)).toThrow(statusOutOfRange(1))
  })

  it.each([-1, 1.5, Number.NaN])('rejects %d in the constructor and in setStatus', (value) => {
    expect(() => new StatusList([0, value], 2)).toThrow(statusOutOfRange(1))

    const list = new StatusList([0, 0], 2)
    expect(() => list.setStatus(1, value)).toThrow(statusOutOfRange(1))
    expect(list.getStatus(1)).toBe(0)
    expect(list.isModified).toBe(false)
  })

  it('rejects a value wider than bitsPerStatus in setStatus', () => {
    const list = new StatusList([0, 0, 0, 0, 0, 0, 0, 1], 1)
    expect(() => list.setStatus(2, 2)).toThrow(statusOutOfRange(2))
    expect(StatusList.decompressStatusListFromBytes(list.compressStatusListToBytes(), 1).getStatus(7)).toBe(1)
  })

  // A write to the array would not set `isModified`, so a StatusListCbor would keep its compressed bytes
  it.each([
    ['created', () => new StatusList([0, 0, 0, 0, 0, 0, 0, 0], 1)],
    [
      'decompressed',
      () =>
        StatusList.decompressStatusListFromBytes(
          new StatusList([0, 0, 0, 0, 0, 0, 0, 0], 1).compressStatusListToBytes(),
          1
        ),
    ],
  ])('does not change a %s list when the array of statusList is changed', (_, create) => {
    const list = create()

    const statuses = list.statusList as number[]
    statuses[1] = 1

    expect(list.getStatus(1)).toBe(0)
    expect(list.statusList[1]).toBe(0)
    expect(list.isModified).toBe(false)
  })

  it('does not change the list when the array it was created from is changed', () => {
    const statuses = [0, 0, 0, 0]
    const list = new StatusList(statuses, 2)

    statuses[1] = 4

    expect(list.getStatus(1)).toBe(0)
  })
})
