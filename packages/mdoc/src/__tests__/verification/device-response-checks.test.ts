import { validationErrors } from '@owf/identity-common'
import { describe, expect, test } from 'vitest'
import { z } from 'zod'
import {
  CoseKey,
  DeviceNamespaces,
  DeviceRequest,
  DeviceResponse,
  DeviceSignedItems,
  DocRequest,
  Document,
  IssuerNamespaces,
  IssuerSigned,
  ItemsRequest,
  KeyAuthorizations,
  MissingRequestedElementError,
  SessionTranscript,
  SignatureAlgorithm,
  VerificationError,
} from '../..'
import { Handover } from '../../mdoc/models/handover'
import { DEVICE_JWK_PRIVATE } from '../config'
import { mdocContext } from '../context'
import { createIssuerSigned, mdlDocType, mdlNamespace } from '../iso-mdoc-dc-api/fixtures'

class NullHandover extends Handover<null> {
  static get encodingSchema() {
    return z.null()
  }
}

const deviceKey = CoseKey.fromJwk(DEVICE_JWK_PRIVATE)
const signature = { signingKey: deviceKey, algorithm: SignatureAlgorithm.ES256 }
const sessionTranscript = SessionTranscript.create({ handover: NullHandover.fromEncodedStructure(null) })
const deviceNamespace = 'com.example.device'

const createDeviceRequest = (namespaces: Record<string, Record<string, boolean>>) =>
  DeviceRequest.create({
    docRequests: [DocRequest.create({ itemsRequest: ItemsRequest.create({ docType: mdlDocType, namespaces }) })],
  })

const familyNameRequest = createDeviceRequest({ [mdlNamespace]: { family_name: true } })
// Only requested device-signed elements are disclosed, so a response with device namespaces
// answers a request that also asks for them.
const familyNameAndSessionIdRequest = createDeviceRequest({
  [mdlNamespace]: { family_name: true },
  [deviceNamespace]: { session_id: false },
})

const createDeviceResponse = async (options: { issuerSigned: IssuerSigned; deviceNamespaces?: DeviceNamespaces }) =>
  await DeviceResponse.createWithDeviceRequest(
    {
      deviceRequest: options.deviceNamespaces ? familyNameAndSessionIdRequest : familyNameRequest,
      sessionTranscript,
      documents: [
        {
          issuerSigned: options.issuerSigned,
          docRequestIndex: 0,
          deviceNamespaces: options.deviceNamespaces,
          signature,
        },
      ],
    },
    mdocContext
  )

/**
 * Verify without throwing on a failed check, so every issue can be asserted on.
 */
const collectIssues = async (deviceResponse: DeviceResponse) => {
  const { issues } = await deviceResponse.safeVerify(
    {
      sessionTranscript,
      trustedCertificates: [],
      disableCertificateChainValidation: true,
    },
    mdocContext
  )
  return issues
}

const sessionIdNamespaces = DeviceNamespaces.create({
  deviceNamespaces: new Map([
    [deviceNamespace, DeviceSignedItems.create({ deviceSignedItems: new Map([['session_id', 'abc']]) })],
  ]),
})

const keyAuthorizationsCode = 'device_key_not_authorized'

/**
 * Assemble a response whose device-signed elements the MSO does not authorize the device key for.
 * `createWithDeviceRequest` refuses to build one — 18013-5 9.1.3.4 binds the mdoc as well as the
 * mdoc reader — so the unauthorized issuer-signed data is swapped in afterwards, the way a
 * non-conformant mdoc would produce it. Device auth stays valid, as it covers the device namespaces
 * and not the MSO.
 */
const createUnauthorizedDeviceResponse = async (issuerSigned: IssuerSigned) => {
  const authorized = await createDeviceResponse({
    issuerSigned: await createIssuerSigned({
      keyAuthorizations: KeyAuthorizations.create({ namespaces: [deviceNamespace] }),
    }),
    deviceNamespaces: sessionIdNamespaces,
  })
  const [document] = authorized.documents ?? []

  return DeviceResponse.createSimple({
    documents: [Document.create({ docType: document.docType, issuerSigned, deviceSigned: document.deviceSigned })],
  })
}

describe('key authorizations (18013-5 9.1.3.4)', () => {
  test('device signed elements without any key authorizations FAIL', async () => {
    const deviceResponse = await createUnauthorizedDeviceResponse(await createIssuerSigned())

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === keyAuthorizationsCode)
    expect(issue).toBeDefined()
    expect(issue?.message).toContain('session_id')
  })

  test('a whole authorized namespace PASSES', async () => {
    const deviceResponse = await createDeviceResponse({
      issuerSigned: await createIssuerSigned({
        keyAuthorizations: KeyAuthorizations.create({ namespaces: [deviceNamespace] }),
      }),
      deviceNamespaces: sessionIdNamespaces,
    })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === keyAuthorizationsCode)
    expect(issue).toBeUndefined()
  })

  test('a per-element authorization PASSES', async () => {
    const deviceResponse = await createDeviceResponse({
      issuerSigned: await createIssuerSigned({
        keyAuthorizations: KeyAuthorizations.create({
          dataElements: new Map([[deviceNamespace, ['session_id']]]),
        }),
      }),
      deviceNamespaces: sessionIdNamespaces,
    })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === keyAuthorizationsCode)
    expect(issue).toBeUndefined()
  })

  test('an authorization for a different element FAILS', async () => {
    const deviceResponse = await createUnauthorizedDeviceResponse(
      await createIssuerSigned({
        keyAuthorizations: KeyAuthorizations.create({
          dataElements: new Map([[deviceNamespace, ['transaction_id']]]),
        }),
      })
    )

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === keyAuthorizationsCode)
    expect(issue).toBeDefined()
  })

  test('empty device namespaces have no key authorization issue', async () => {
    const deviceResponse = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === keyAuthorizationsCode)
    expect(issue).toBeUndefined()
  })

  test('creating a response with requested unauthorized device signed elements throws', async () => {
    await expect(
      createDeviceResponse({ issuerSigned: await createIssuerSigned(), deviceNamespaces: sessionIdNamespaces })
    ).rejects.toThrow(MissingRequestedElementError)
  })

  test('unrequested unauthorized device signed elements are not disclosed', async () => {
    const deviceResponse = await DeviceResponse.createWithDeviceRequest(
      {
        deviceRequest: familyNameRequest,
        sessionTranscript,
        documents: [
          {
            issuerSigned: await createIssuerSigned(),
            docRequestIndex: 0,
            deviceNamespaces: sessionIdNamespaces,
            signature,
          },
        ],
      },
      mdocContext
    )

    expect(deviceResponse.documents?.[0].deviceSigned.deviceNamespaces.deviceNamespaces.size).toBe(0)
    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === keyAuthorizationsCode)
    expect(issue).toBeUndefined()
  })

  test('creating a response with authorized device signed elements succeeds', async () => {
    const deviceResponse = await createDeviceResponse({
      issuerSigned: await createIssuerSigned({
        keyAuthorizations: KeyAuthorizations.create({ dataElements: new Map([[deviceNamespace, ['session_id']]]) }),
      }),
      deviceNamespaces: sessionIdNamespaces,
    })

    expect(deviceResponse.documents).toHaveLength(1)
  })
})

describe('document docType (18013-5 9.3.1)', () => {
  test('a document with the docType of the MSO PASSES', async () => {
    const deviceResponse = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'doc_type_mismatch')
    expect(issue).toBeUndefined()
  })

  test('a document with another docType than the MSO FAILS without a device request', async () => {
    const disclosed = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })
    const [document] = disclosed.documents ?? []
    const deviceResponse = DeviceResponse.createSimple({
      documents: [
        Document.create({
          docType: 'org.example.other',
          issuerSigned: document.issuerSigned,
          deviceSigned: document.deviceSigned,
        }),
      ],
    })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'doc_type_mismatch')
    expect(issue).toBeDefined()
    expect(issue?.message).toContain("'org.example.other'")
  })
})

describe('response version (18013-5 8.1)', () => {
  test.each([
    ['1.0', true],
    ['1.1', true],
    ['2.0', false],
    ['1', false],
  ])('version %s is supported: %s', async (version, supported) => {
    const disclosed = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })
    const deviceResponse = DeviceResponse.createSimple({ version, documents: disclosed.documents })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'unsupported')
    expect(issue === undefined).toBe(supported)
  })
})

describe('response status (18013-5 8.3.2.1.2.3, Table 8)', () => {
  test('a non-zero status with documents FAILS', async () => {
    const disclosed = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })
    const deviceResponse = DeviceResponse.createSimple({ documents: disclosed.documents, status: 10 })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'not_allowed')
    expect(issue).toBeDefined()
    expect(issue?.message).toContain('status 10')
  })

  test('a non-zero status without documents PASSES', async () => {
    const deviceResponse = DeviceResponse.createSimple({ status: 10 })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'not_allowed')
    expect(issue).toBeUndefined()
  })

  test('status 0 with documents PASSES', async () => {
    const deviceResponse = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'not_allowed')
    expect(issue).toBeUndefined()
  })
})

describe('duplicate element identifiers (18013-5 8.3.2.1.2.2)', () => {
  test('two items with the same element identifier in one namespace FAIL', async () => {
    const issuerSigned = await createIssuerSigned()
    const items = issuerSigned.getIssuerNamespace(mdlNamespace) ?? []
    const familyName = items.find((item) => item.elementIdentifier === 'family_name')
    expect(familyName).toBeDefined()

    // Built directly rather than through createWithDeviceRequest, whose limit-disclosure step
    // rebuilds the namespaces from the request and would drop the duplicate.
    const disclosed = await createDeviceResponse({ issuerSigned })
    const [document] = disclosed.documents ?? []

    const deviceResponse = DeviceResponse.createSimple({
      documents: [
        Document.create({
          docType: document.docType,
          deviceSigned: document.deviceSigned,
          issuerSigned: IssuerSigned.create({
            issuerAuth: issuerSigned.issuerAuth,
            // The same item twice: each digest still matches, isolating the duplicate check.
            issuerNamespaces: IssuerNamespaces.create({
              issuerNamespaces: new Map([
                [mdlNamespace, [familyName as (typeof items)[number], familyName as (typeof items)[number]]],
              ]),
            }),
          }),
        }),
      ],
    })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'duplicate_element')
    expect(issue).toBeDefined()
    expect(issue?.message).toContain('family_name')
  })

  test('distinct element identifiers PASS', async () => {
    const deviceResponse = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })

    const issue = (await collectIssues(deviceResponse)).find(({ code }) => code === 'duplicate_element')
    expect(issue).toBeUndefined()
  })
})

describe('verify and safeVerify', () => {
  const options = { sessionTranscript, trustedCertificates: [], disableCertificateChainValidation: true }

  /** A response with a valid document, and one with another docType, which its device signature covers */
  const createPartlyInvalidResponse = async () => {
    const disclosed = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })
    const [document] = disclosed.documents ?? []
    const { issuerSigned, deviceSigned } = document
    return DeviceResponse.createSimple({
      documents: [document, Document.create({ docType: 'org.example\nother', issuerSigned, deviceSigned })],
    })
  }

  test('safeVerify returns every failed check, for the response and for each document', async () => {
    const result = await (await createPartlyInvalidResponse()).safeVerify(options, mdocContext)

    expect(result.valid).toBe(false)
    expect(validationErrors(result)).toMatchObject([
      { code: 'invalid_signature', path: ['documents', 1, 'deviceSigned', 'deviceAuth', 'deviceSignature'] },
      {
        code: 'doc_type_mismatch',
        path: ['documents', 1, 'docType'],
        context: { expected: mdlDocType, actual: 'org.example\nother' },
      },
    ])
    expect(result.documents.map(({ valid }) => valid)).toStrictEqual([true, false])
    expect(validationErrors(result.documents[1]).map(({ path }) => path)).toStrictEqual([
      ['deviceSigned', 'deviceAuth', 'deviceSignature'],
      ['docType'],
    ])
  })

  test('verify throws every failed check, with the values of the response escaped in the message', async () => {
    const error = await (await createPartlyInvalidResponse()).verify(options, mdocContext).catch((error) => error)

    expect(error).toBeInstanceOf(VerificationError)
    expect(error.findIssue('invalid_signature')).toBeDefined()
    expect(error.findIssue('doc_type_mismatch').message).toContain("'org.example\\nother'")
  })

  test('verify returns the warnings of a valid response', async () => {
    const deviceResponse = await createDeviceResponse({ issuerSigned: await createIssuerSigned() })

    await expect(deviceResponse.verify(options, mdocContext)).resolves.toMatchObject({
      valid: true,
      issues: [{ severity: 'warning', code: 'status_not_checked' }],
    })
  })
})
