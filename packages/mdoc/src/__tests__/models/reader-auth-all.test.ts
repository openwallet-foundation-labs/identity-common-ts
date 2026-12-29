import { cborDecode, cborEncode, type DataItem } from '@owf/cose'
import { hex } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import z from 'zod'
import {
  Capabilities,
  DeviceEngagement,
  DeviceRequest,
  DocRequest,
  EReaderKey,
  Holder,
  ItemsRequest,
  ReaderAuthenticationAll,
  SessionTranscript,
} from '../..'
import { Handover } from '../../mdoc/models/handover'
import { mdocContext } from '../context'

// The examples of ISO/IEC 18013-5 second edition (FDIS) Annex D.4 (session transcript) and D.6.3 (reader
// authentication over all requests), as published in the test vectors of openwallet-foundation/multipaz.
const sessionTranscriptBytes = hex.decode(
  '83d818586ea50063312e31018201d818584ba40102200121582040e76f8771ac8171dbc6b16837a9f1a5ec24e283d082d69481c56210f7e5ae842258204f380c72df31f4278e76703c5559afb4b5e220438e420932206118390d1cbbc80281830201a400f401f402f403f5058006a203f504f5d818584ba401022001215820868e9ccbe009bc3808aaafa8a20195239f886194c4a18a873a16f4d3b6b2d2bd2258206e68c1b8e81ee02b53d21ba3fd17fa81518b32fddabb7edbbb19d2bf847630b482d8185870a100a50063312e31018201d818584ba40102200121582040e76f8771ac8171dbc6b16837a9f1a5ec24e283d082d69481c56210f7e5ae842258204f380c72df31f4278e76703c5559afb4b5e220438e420932206118390d1cbbc80281830201a400f401f402f403f5058006a203f504f5d8185886a100a30063312e31018201d818584ba401022001215820868e9ccbe009bc3808aaafa8a20195239f886194c4a18a873a16f4d3b6b2d2bd2258206e68c1b8e81ee02b53d21ba3fd17fa81518b32fddabb7edbbb19d2bf847630b40281830201a700f501f502f503f50b50a33ccbe4c02a45198d07a407592f229a144775a75698b1ca01151881'
)
const deviceRequestBytes = hex.decode(
  'a46776657273696f6e63312e316b646f63526571756573747382a16c6974656d7352657175657374d81859011da367646f6354797065756f72672e69736f2e31383031332e352e312e6d444c6a6e616d65537061636573a1716f72672e69736f2e31383031332e352e31a468706f727472616974f46a676976656e5f6e616d65f46b6167655f6f7665725f3138f46b66616d696c795f6e616d65f46b72657175657374496e666fa177616c7465726e617469766544617461456c656d656e747381a270726571756573746564456c656d656e7482716f72672e69736f2e31383031332e352e316b6167655f6f7665725f313876616c7465726e6174697665456c656d656e7453657473828182716f72672e69736f2e31383031332e352e316c6167655f696e5f79656172738182716f72672e69736f2e31383031332e352e316a62697274685f64617465a16c6974656d7352657175657374d818590117a367646f6354797065776f72672e69736f2e32333232302e70686f746f69642e316a6e616d65537061636573a16f6f72672e69736f2e32333232302e31a468706f727472616974f46a676976656e5f6e616d65f46b6167655f6f7665725f3138f46b66616d696c795f6e616d65f46b72657175657374496e666fa177616c7465726e617469766544617461456c656d656e747381a270726571756573746564456c656d656e74826f6f72672e69736f2e32333232302e316b6167655f6f7665725f313876616c7465726e6174697665456c656d656e74536574738281826f6f72672e69736f2e32333232302e316c6167655f696e5f796561727381826f6f72672e69736f2e32333232302e316a62697274685f646174656d72656164657241757468416c6c81845829a201261822822f58208ff2701139c91bc2d354f15e30acc676e7d82888840eab4fa87613d43d68d9aca1182159020830820204308201aaa003020102021041910c1c794642e8ef88f3e76725cd5a300a06082a8648ce3d0403023048310b3009060355040613025855311d301b060355040a0c144578616d706c65205665726966696572204f7267311a301806035504030c114578616d706c6520526561646572204341301e170d3236313230313030303030305a170d3239313230313030303030305a30193117301506035504030c0e4578616d706c65205265616465723059301306072a8648ce3d020106082a8648ce3d030107034200040c824bb2acff36b36a93a6625c0f030554aa8a44fd67d73979199bee7781c866f953696156fecb9a84217613f7cfcfe5c9756c0c706c9d1417a1f876190d0b89a381a43081a1301f0603551d23041830168014cbd6d51e96642c926c4ebe4f21c8428343b22911301d0603551d0e04160414d755f706a6fd7487e9921f4a2075d52477dc741e300e0603551d0f0101ff040403020780301e0603551d250101ff04143012060728818c5d05010606072881b534040106302f0603551d1f042830263024a022a020861e68747470733a2f2f6578616d706c652e6f72672f7265616465722f63726c300a06082a8648ce3d0403020348003045022100fdf6dd320cddc8e081360351ec16003730ca4106846716967f2a76ce161d3c3e02203c7c611c102bc0ab683b5edd3b6f4ea2dc015231736b66656ba98fb4d7bfc3f4f6584080bd73d9af3d790a0a6d44850c0f301d3a3c8a219ec7a4627f190c37d884f45bfe1a2afae474a43c33736558d3fea217238e4b2e9f01b95f8abd6dc2ce8e71ef7164657669636552657175657374496e666fd818584aa168757365436173657381a3696d616e6461746f7279f56c646f63756d656e745365747382810081016c707572706f736548696e7473a1716f72672e69736f2e6a7463312e7363313701'
)
const readerAuthenticationAllBytes = hex.decode(
  'd818590467847752656164657241757468656e7469636174696f6e416c6c83d818586ea50063312e31018201d818584ba40102200121582040e76f8771ac8171dbc6b16837a9f1a5ec24e283d082d69481c56210f7e5ae842258204f380c72df31f4278e76703c5559afb4b5e220438e420932206118390d1cbbc80281830201a400f401f402f403f5058006a203f504f5d818584ba401022001215820868e9ccbe009bc3808aaafa8a20195239f886194c4a18a873a16f4d3b6b2d2bd2258206e68c1b8e81ee02b53d21ba3fd17fa81518b32fddabb7edbbb19d2bf847630b482d8185870a100a50063312e31018201d818584ba40102200121582040e76f8771ac8171dbc6b16837a9f1a5ec24e283d082d69481c56210f7e5ae842258204f380c72df31f4278e76703c5559afb4b5e220438e420932206118390d1cbbc80281830201a400f401f402f403f5058006a203f504f5d8185886a100a30063312e31018201d818584ba401022001215820868e9ccbe009bc3808aaafa8a20195239f886194c4a18a873a16f4d3b6b2d2bd2258206e68c1b8e81ee02b53d21ba3fd17fa81518b32fddabb7edbbb19d2bf847630b40281830201a700f501f502f503f50b50a33ccbe4c02a45198d07a407592f229a144775a75698b1ca0115188182d81859011da367646f6354797065756f72672e69736f2e31383031332e352e312e6d444c6a6e616d65537061636573a1716f72672e69736f2e31383031332e352e31a468706f727472616974f46a676976656e5f6e616d65f46b6167655f6f7665725f3138f46b66616d696c795f6e616d65f46b72657175657374496e666fa177616c7465726e617469766544617461456c656d656e747381a270726571756573746564456c656d656e7482716f72672e69736f2e31383031332e352e316b6167655f6f7665725f313876616c7465726e6174697665456c656d656e7453657473828182716f72672e69736f2e31383031332e352e316c6167655f696e5f79656172738182716f72672e69736f2e31383031332e352e316a62697274685f64617465d818590117a367646f6354797065776f72672e69736f2e32333232302e70686f746f69642e316a6e616d65537061636573a16f6f72672e69736f2e32333232302e31a468706f727472616974f46a676976656e5f6e616d65f46b6167655f6f7665725f3138f46b66616d696c795f6e616d65f46b72657175657374496e666fa177616c7465726e617469766544617461456c656d656e747381a270726571756573746564456c656d656e74826f6f72672e69736f2e32333232302e316b6167655f6f7665725f313876616c7465726e6174697665456c656d656e74536574738281826f6f72672e69736f2e32333232302e316c6167655f696e5f796561727381826f6f72672e69736f2e32333232302e316a62697274685f64617465d818584aa168757365436173657381a3696d616e6461746f7279f56c646f63756d656e745365747382810081016c707572706f736548696e7473a1716f72672e69736f2e6a7463312e7363313701'
)

/** Keeps the handover of the example as is, as this library has no structure for it. */
class ExampleHandover extends Handover<unknown> {
  static override get encodingSchema() {
    return z.unknown()
  }
  public override get requiresDeviceEngagement() {
    return true
  }
  public override get requiresReaderKey() {
    return true
  }
}

const [deviceEngagementBytes, eReaderKeyBytes, handover] = cborDecode(sessionTranscriptBytes) as [
  DataItem,
  DataItem,
  unknown,
]
const sessionTranscript = SessionTranscript.create({
  deviceEngagement: DeviceEngagement.fromDataItem(deviceEngagementBytes),
  eReaderKey: EReaderKey.fromDataItem(eReaderKeyBytes),
  handover: ExampleHandover.fromEncodedStructure(handover),
})

describe('ISO/IEC 18013-5 second edition Annex D.6.3', () => {
  test('the ReaderAuthenticationAllBytes are those of the example', () => {
    const deviceRequest = DeviceRequest.decode(deviceRequestBytes)

    const readerAuthenticationAll = ReaderAuthenticationAll.create({
      sessionTranscript,
      itemsRequests: deviceRequest.docRequests.map(({ itemsRequest }) => itemsRequest),
      deviceRequestInfo: deviceRequest.deviceRequestInfo,
    })

    expect(hex.encode(readerAuthenticationAll.encode({ asDataItem: true }))).toBe(
      hex.encode(readerAuthenticationAllBytes)
    )
  })

  test('the readerAuthAll of the example verifies', async () => {
    const deviceRequest = DeviceRequest.decode(deviceRequestBytes)
    expect(deviceRequest.version).toBe('1.1')
    expect(deviceRequest.readerAuthAll).toHaveLength(1)
    const [readerCertificate] = deviceRequest.readerAuthAll?.[0].certificateChain ?? []

    const { docRequests } = await Holder.verifyDeviceRequest(
      {
        deviceRequest,
        sessionTranscript,
        trustedCertificates: [readerCertificate],
        now: new Date('2027-02-01T12:00:00Z'),
      },
      mdocContext
    )

    expect(docRequests.map((docRequest) => docRequest.trustedReaderAuthAllCertificateChain)).toEqual([
      [readerCertificate],
      [readerCertificate],
    ])
  })

  test('the device request encodes as received', () => {
    expect(hex.encode(DeviceRequest.decode(deviceRequestBytes).encode())).toBe(
      hex.encode(cborEncode(cborDecode(deviceRequestBytes)))
    )
  })

  test('the device engagement of the example supports readerAuthAll', () => {
    const deviceEngagement = DeviceEngagement.fromDataItem(deviceEngagementBytes)

    expect(deviceEngagement.capabilities?.readerAuthAllSupport).toBe(true)
    // An entry this library doesn't know, such as key 4 here, is kept.
    expect(deviceEngagement.capabilities?.encodedStructure).toEqual(
      new Map([
        [3, true],
        [4, true],
      ])
    )
  })
})

describe('ReaderAuthenticationAll', () => {
  const itemsRequests = ['org.example.first', 'org.example.second'].map((docType) =>
    ItemsRequest.create({ docType, namespaces: { [docType]: { element: true } } })
  )

  test('has null for a device request without device request info, and round-trips', () => {
    const encoded = ReaderAuthenticationAll.create({ sessionTranscript, itemsRequests }).encode()

    expect((cborDecode(encoded) as Array<unknown>)[3]).toBeNull()
    // The handover of the example can't be decoded, so decode it with one that can.
    const withNfcHandover = cborDecode(encoded) as Array<Array<unknown>>
    withNfcHandover[1][2] = [Uint8Array.of(1), null]
    const decoded = ReaderAuthenticationAll.decode(cborEncode(withNfcHandover))
    expect(decoded.itemsRequests.map(({ docType }) => docType)).toEqual(['org.example.first', 'org.example.second'])
    expect(decoded.deviceRequestInfo).toBeNull()
    expect(hex.encode(decoded.encode())).toBe(hex.encode(cborEncode(withNfcHandover)))
  })
})

describe('DeviceRequest with readerAuthAll', () => {
  const docRequests = [
    DocRequest.create({
      itemsRequest: ItemsRequest.create({ docType: 'org.example', namespaces: { 'org.example': { element: true } } }),
    }),
  ]
  const readerAuthAll = DeviceRequest.decode(deviceRequestBytes).readerAuthAll

  test("defaults to version '1.1'", () => {
    expect(DeviceRequest.create({ docRequests, readerAuthAll }).version).toBe('1.1')
    expect(DeviceRequest.create({ docRequests }).version).toBe('1.0')
  })

  test.each([
    ['an empty array', []],
    ['a single signature', new Map()],
    ['null', null],
  ])('rejects %s', (_, value) => {
    const encoded = cborDecode(DeviceRequest.create({ docRequests }).encode()) as Map<string, unknown>
    encoded.set('readerAuthAll', value)

    expect(() => DeviceRequest.decode(cborEncode(encoded))).toThrow()
  })
})

describe('Capabilities', () => {
  const { security } = DeviceEngagement.fromDataItem(deviceEngagementBytes)

  test('round-trips in key 6 of the device engagement', () => {
    const deviceEngagement = DeviceEngagement.create({
      version: '1.1',
      security,
      capabilities: Capabilities.create({ readerAuthAllSupport: true }),
    })

    expect((cborDecode(deviceEngagement.encode()) as Map<number, unknown>).get(6)).toEqual(new Map([[3, true]]))
    expect(DeviceEngagement.decode(deviceEngagement.encode()).capabilities?.readerAuthAllSupport).toBe(true)
  })

  test('does not support readerAuthAll without the entry', () => {
    expect(Capabilities.fromEncodedStructure(new Map([[4, true]])).readerAuthAllSupport).toBe(false)
  })

  test.each([false, 1, null])('rejects a ReaderAuthAllSupport of %s, as it is always true', (value) => {
    expect(() => Capabilities.fromEncodedStructure(new Map([[3, value]]))).toThrow()
  })
})
