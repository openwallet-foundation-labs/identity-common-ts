import { CborStructure, type CoseKey, MacAlgorithm, TypedMap, typedMap } from '@owf/cose'
import { errorMessageValue } from '@owf/identity-common'
import { z } from 'zod'
import type { MdocContext } from '../../context'
import {
  describeUnauthorizedDeviceSignedElements,
  findUnauthorizedDeviceSignedElements,
} from '../../utils/keyAuthorizations'
import {
  assertVerified,
  errorReason,
  MdocVerificationIssues,
  type MdocVerificationResult,
} from '../verification-result'
import { DeviceAuthentication } from './device-authentication'
import { DeviceMac, type DeviceMacEncodedStructure } from './device-mac'
import { DeviceSignature, type DeviceSignatureEncodedStructure } from './device-signature'
import type { Document } from './document'
import type { SessionTranscript } from './session-transcript'

const zDeviceAuth = typedMap([
  ['deviceSignature', z.instanceof(DeviceSignature).exactOptional()],
  ['deviceMac', z.instanceof(DeviceMac).exactOptional()],
] as const)

// ISO/IEC 18013-5 9.1.3.4: DeviceAuth = { "deviceSignature" : DeviceSignature // "deviceMac" : DeviceMac }
// The refinement is applied to the decoded schema, as both decoding and `fromDecodedStructure` validate against it.
const zDeviceAuthDecoded = zDeviceAuth.out.refine(
  (map) => [map.get('deviceMac'), map.get('deviceSignature')].filter((i) => i !== undefined).length === 1,
  { error: () => 'deviceAuth must contain either a deviceMac or deviceSignature, but not both or neither' }
)

export type DeviceAuthDecodedStructure = z.output<typeof zDeviceAuth>
export type DeviceAuthEncodedStructure = z.input<typeof zDeviceAuth>

export type DeviceAuthVerifyOptions = {
  document: Document
  ephemeralReaderKey?: CoseKey
  sessionTranscript: SessionTranscript | Uint8Array
}

export type DeviceAuthOptions = {
  deviceSignature?: DeviceSignature
  deviceMac?: DeviceMac
}

export class DeviceAuth extends CborStructure<DeviceAuthEncodedStructure, DeviceAuthDecodedStructure> {
  public static override get encodingSchema() {
    return z.codec(zDeviceAuth.in, zDeviceAuthDecoded, {
      decode: (input) => {
        const map: DeviceAuthDecodedStructure = TypedMap.fromMap(input)

        if (input.has('deviceSignature')) {
          map.set(
            'deviceSignature',
            DeviceSignature.fromEncodedStructure(input.get('deviceSignature') as DeviceSignatureEncodedStructure)
          )
        }
        if (input.has('deviceMac')) {
          map.set('deviceMac', DeviceMac.fromEncodedStructure(input.get('deviceMac') as DeviceMacEncodedStructure))
        }
        return map
      },
      encode: (output) => {
        const map = output.toMap() as Map<unknown, unknown>
        const deviceSignature = output.get('deviceSignature')
        if (deviceSignature) {
          map.set('deviceSignature', deviceSignature.encodedStructure)
        }
        const deviceMac = output.get('deviceMac')
        if (deviceMac) {
          map.set('deviceMac', deviceMac.encodedStructure)
        }
        return map
      },
    })
  }

  public get deviceSignature() {
    return this.structure.get('deviceSignature')
  }

  public get deviceMac() {
    return this.structure.get('deviceMac')
  }

  /**
   * Verify the device signature or device MAC, and that the device key is authorized for the elements it signs. The
   * paths of the issues are relative to the `document`.
   *
   * @throws VerificationError with the issues when a check fails
   */
  public async verify(
    options: DeviceAuthVerifyOptions,
    ctx: Pick<MdocContext, 'crypto' | 'cose'>
  ): Promise<MdocVerificationResult> {
    return assertVerified(await this.safeVerify(options, ctx))
  }

  /** {@link DeviceAuth.verify}, but returns a failed check as an issue of a result that is not `valid` */
  public async safeVerify(
    options: DeviceAuthVerifyOptions,
    ctx: Pick<MdocContext, 'crypto' | 'cose'>
  ): Promise<MdocVerificationResult> {
    const issues = new MdocVerificationIssues()
    const path = ['deviceSigned', 'deviceAuth']

    const { deviceKey } = options.document.issuerSigned.issuerAuth.mobileSecurityObject.deviceKeyInfo

    this.verifyKeyAuthorizations(options.document, issues)

    const deviceMac = this.structure.get('deviceMac')
    const deviceSignature = this.structure.get('deviceSignature')

    // The schema already enforces this, but a signature must never be accepted while a MAC is also present
    if ((deviceSignature === undefined) === (deviceMac === undefined)) {
      issues.add({
        code: 'invalid_value',
        path,
        message: 'Device Auth must contain either a deviceSignature or deviceMac element, but not both',
      })
      return issues.result()
    }

    const deviceAuthenticationBytes = DeviceAuthentication.create({
      sessionTranscript: options.sessionTranscript,
      docType: options.document.docType,
      deviceNamespaces: options.document.deviceSigned.deviceNamespaces,
    }).encode({ asDataItem: true })

    if (deviceSignature) {
      let message = 'The device signature is invalid'
      let isValid = false
      try {
        isValid = await deviceSignature.verifySignature(
          { key: deviceKey, detachedPayload: deviceAuthenticationBytes },
          ctx.cose.sign1
        )
      } catch (error) {
        message = `Unable to verify deviceAuth signature (ECDSA/EdDSA): ${errorReason(error)}`
      }
      if (!isValid) issues.add({ code: 'invalid_signature', path: [...path, 'deviceSignature'], message })
    }

    if (deviceMac) {
      if (deviceMac.algorithm !== MacAlgorithm.HS256) {
        issues.add({
          code: 'unsupported',
          path: [...path, 'deviceMac'],
          message: 'Device MAC must use alg 5 (HMAC 256/256)',
          context: { supported: [MacAlgorithm.HS256] },
        })
        return issues.result()
      }

      if (!options.ephemeralReaderKey) {
        issues.add({
          code: 'invalid_argument',
          path: [...path, 'deviceMac'],
          message: 'Ephemeral reader key must be present when using MAC authentication',
          context: { argument: 'ephemeralReaderKey' },
        })
        return issues.result()
      }

      let message = 'The device MAC is invalid'
      let isValid = false
      try {
        isValid = await deviceMac.verify(
          {
            key: options.ephemeralReaderKey,
            peerPublicKey: deviceKey,
            sessionTranscript: options.sessionTranscript,
            detachedPayload: deviceAuthenticationBytes,
          },
          ctx
        )
      } catch (error) {
        message = `Unable to verify deviceAuth MAC: ${errorReason(error)}`
      }
      if (!isValid) issues.add({ code: 'invalid_signature', path: [...path, 'deviceMac'], message })
    }

    return issues.result()
  }

  /**
   * The mdoc reader half of the ISO/IEC 18013-5 9.1.3.4 key authorization rule, which
   * {@link findUnauthorizedDeviceSignedElements} states in full. `DeviceResponse` enforces the
   * mdoc half of the same rule when it creates a response.
   */
  private verifyKeyAuthorizations(document: Document, issues: MdocVerificationIssues) {
    const unauthorized = findUnauthorizedDeviceSignedElements({
      deviceNamespaces: document.deviceSigned.deviceNamespaces,
      keyAuthorizations: document.issuerSigned.issuerAuth.mobileSecurityObject.deviceKeyInfo.keyAuthorizations,
    })

    if (unauthorized.length === 0) return

    issues.add({
      code: 'device_key_not_authorized',
      path: ['deviceSigned', 'deviceNamespaces'],
      message: errorMessageValue(describeUnauthorizedDeviceSignedElements(unauthorized), 1000),
      context: { elements: unauthorized },
    })
  }

  public static create(options: DeviceAuthOptions): DeviceAuth {
    const map: DeviceAuthDecodedStructure = new TypedMap([])
    if (options.deviceSignature) {
      map.set('deviceSignature', options.deviceSignature)
    }
    if (options.deviceMac) {
      map.set('deviceMac', options.deviceMac)
    }

    // biome-ignore lint/complexity/noThisInStatic: this.fromDecodedStructure is intentional for subclass support
    return this.fromDecodedStructure(map)
  }
}
