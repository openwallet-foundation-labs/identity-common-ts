import type { MdocContext } from './context.js'
import {
  DeviceRequest,
  DeviceResponse,
  type DeviceResponseVerificationResult,
  type DeviceResponseVerifyOptions,
} from './mdoc/index.js'
import { assertVerified } from './mdoc/verification-result.js'
import {
  type DeviceRequestMatchOptions,
  type DeviceRequestMatchResult,
  matchDeviceRequest,
} from './utils/matchDeviceRequest.js'

export type VerifyDeviceResponseOptions = DeviceResponseVerifyOptions & { deviceResponse: Uint8Array | DeviceResponse }

// biome-ignore lint/complexity/noStaticOnlyClass: part of the public API
export class Verifier {
  /**
   * Verify a device response, and match it with the `deviceRequest` when it is given.
   *
   * @throws VerificationError with the issues when a check fails
   */
  public static async verifyDeviceResponse(
    options: VerifyDeviceResponseOptions,
    ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto' | 'fetch' | 'fetchLimits'>
  ): Promise<DeviceResponseVerificationResult> {
    return assertVerified(await Verifier.safeVerifyDeviceResponse(options, ctx))
  }

  /** {@link Verifier.verifyDeviceResponse}, but returns a failed check as an issue of a result that is not `valid` */
  public static async safeVerifyDeviceResponse(
    options: VerifyDeviceResponseOptions,
    ctx: Pick<MdocContext, 'cose' | 'x509' | 'crypto' | 'fetch' | 'fetchLimits'>
  ): Promise<DeviceResponseVerificationResult> {
    const deviceResponse =
      options.deviceResponse instanceof DeviceResponse
        ? options.deviceResponse
        : DeviceResponse.decode(options.deviceResponse)

    return deviceResponse.safeVerify(options, ctx)
  }

  /**
   * Match a device response against the device request it answers, without verifying it. See
   * {@link matchDeviceRequest} for what is matched.
   *
   * `Verifier.verifyDeviceResponse` runs the same match as part of verification when a
   * `deviceRequest` is passed, with the issues of
   * `validateDeviceRequestMatch`, and returns it as `deviceRequestMatch`.
   */
  public static matchDeviceRequest(options: {
    deviceRequest: Uint8Array | DeviceRequest
    deviceResponse: Uint8Array | DeviceResponse
    matchOptions?: DeviceRequestMatchOptions
    /**
     * See `issuerCertificateChains` of {@link matchDeviceRequest}: without them, no document
     * satisfies a doc request that names issuers, as the x5chain is not trusted.
     */
    issuerCertificateChains?: Array<Array<Uint8Array> | undefined>
  }): DeviceRequestMatchResult {
    return matchDeviceRequest({
      matchOptions: options.matchOptions,
      issuerCertificateChains: options.issuerCertificateChains,
      deviceRequest:
        options.deviceRequest instanceof DeviceRequest
          ? options.deviceRequest
          : DeviceRequest.decode(options.deviceRequest),
      deviceResponse:
        options.deviceResponse instanceof DeviceResponse
          ? options.deviceResponse
          : DeviceResponse.decode(options.deviceResponse),
    })
  }
}
