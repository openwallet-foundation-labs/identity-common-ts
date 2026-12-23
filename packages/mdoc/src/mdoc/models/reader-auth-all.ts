import { Sign1, type Sign1DecodedStructure, type Sign1EncodedStructure, type Sign1Options } from '@owf/cose'

export type ReaderAuthAllEncodedStructure = Sign1EncodedStructure
export type ReaderAuthAllDecodedStructure = Sign1DecodedStructure
export type ReaderAuthAllOptions = Sign1Options

/**
 * One signature of the `readerAuthAll` of a device request (ISO/IEC 18013-5 second edition 10.2.2, 12.5), over the
 * `ReaderAuthenticationAll` structure. It covers every items request and the device request info, where a `ReaderAuth`
 * covers one items request. `Holder.verifyDeviceRequest` and `IsoMdocDcApi.parseRequest` verify it.
 */
export class ReaderAuthAll extends Sign1 {
  public static create(options: ReaderAuthAllOptions) {
    // biome-ignore lint/complexity/noThisInStatic: `super.create` keeps `this` bound to the subclass
    return super.create(options) as ReaderAuthAll
  }
}
