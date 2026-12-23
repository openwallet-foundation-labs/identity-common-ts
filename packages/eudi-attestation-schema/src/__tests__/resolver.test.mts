import { createHash } from 'node:crypto'
import { describe, expect, it } from 'vitest'
import { schemaMeta, schemaUri } from '../builders'
import { resolveSchemaReferences } from '../resolver'

function withSri(content: string): string {
  const digest = createHash('sha256').update(Buffer.from(content, 'utf8')).digest('base64')
  return `sha256-${digest}`
}

const RULEBOOK_INTEGRITY = 'sha256-cJe/IG7DijmXd2FpecyWJVnZ9EuKKprly5auxGm1uIw='

describe('resolveSchemaReferences', () => {
  it('resolves JSON string schema documents', async () => {
    const content = '{"type":"object","properties":{"given_name":{"type":"string"}}}'
    const meta = schemaMeta()
      .id('https://example.com/attestation/resolver-json-string')
      .version('1.0.0')
      .rulebookURI('https://example.com/rulebook.md')
      .rulebookIntegrity(RULEBOOK_INTEGRITY)
      .attestationLoS('iso_18045_basic')
      .bindingType('key')
      .addSchemaUri(
        schemaUri()
          .format('dc+sd-jwt')
          .uri('https://example.com/sd-jwt.json')
          .integrity(withSri(content))
          .meta({ vct: 'eu.example.1' })
          .build()
      )
      .build()

    const result = await resolveSchemaReferences({
      schemaMeta: meta,
      resolve: async () => ({ content }),
      verifyIntegrity: true,
    })

    expect(result).toHaveLength(1)
    expect(result[0].format).toBe('dc+sd-jwt')
  })

  it('filters by selected formats', async () => {
    const sdJwtContent = '{"$id":"schema-1"}'
    const mdocContent = '{"$id":"schema-2"}'

    const meta = schemaMeta()
      .id('https://example.com/attestation/resolver-filter')
      .version('1.0.0')
      .rulebookURI('https://example.com/rulebook.md')
      .rulebookIntegrity(RULEBOOK_INTEGRITY)
      .attestationLoS('iso_18045_basic')
      .bindingType('key')
      .addSchemaUri(
        schemaUri()
          .format('dc+sd-jwt')
          .uri('https://example.com/sd-jwt.json')
          .integrity(withSri(sdJwtContent))
          .meta({ vct: 'eu.example.1' })
          .build()
      )
      .addSchemaUri(
        schemaUri()
          .format('mso_mdoc')
          .uri('https://example.com/mdoc.json')
          .integrity(withSri(mdocContent))
          .meta({ doctype_value: 'org.iso.18013.5.1.mDL' })
          .build()
      )
      .build()

    const result = await resolveSchemaReferences({
      schemaMeta: meta,
      selectedFormats: ['mso_mdoc'],
      resolve: async (uri) => ({ content: uri.includes('mdoc') ? mdocContent : sdJwtContent }),
      verifyIntegrity: true,
    })

    expect(result).toHaveLength(1)
    expect(result[0].format).toBe('mso_mdoc')
  })

  it('throws with indexed context when resolver fails', async () => {
    const content = '{}'
    const meta = schemaMeta()
      .id('https://example.com/attestation/resolver-failure')
      .version('1.0.0')
      .rulebookURI('https://example.com/rulebook.md')
      .rulebookIntegrity(RULEBOOK_INTEGRITY)
      .attestationLoS('iso_18045_basic')
      .bindingType('key')
      .addSchemaUri(
        schemaUri()
          .format('dc+sd-jwt')
          .uri('https://example.com/sd-jwt.json')
          .integrity(withSri(content))
          .meta({ vct: 'eu.example.1' })
          .build()
      )
      .build()

    await expect(
      resolveSchemaReferences({
        schemaMeta: meta,
        resolve: async () => {
          throw new Error('network down')
        },
      })
    ).rejects.toThrow('schemaURIs[0].uri resolve failed: network down')
  })

  it('throws when integrity mismatch happens', async () => {
    const content = '{"type":"object"}'

    const meta = schemaMeta()
      .id('https://example.com/attestation/resolver-integrity-mismatch')
      .version('1.0.0')
      .rulebookURI('https://example.com/rulebook.md')
      .rulebookIntegrity(RULEBOOK_INTEGRITY)
      .attestationLoS('iso_18045_basic')
      .bindingType('key')
      .addSchemaUri(
        schemaUri()
          .format('dc+sd-jwt')
          .uri('https://example.com/sd-jwt.json')
          .integrity(withSri('{"different":true}'))
          .meta({ vct: 'eu.example.1' })
          .build()
      )
      .build()

    await expect(
      resolveSchemaReferences({
        schemaMeta: meta,
        verifyIntegrity: true,
        resolve: async () => ({ content }),
      })
    ).rejects.toThrow('schemaURIs[0].integrity mismatch')
  })

  it('verifies integrity over the bytes of a Uint8Array view, not its whole buffer', async () => {
    const content = '{"type":"object","properties":{"given_name":{"type":"string"}}}'
    const bytes = new TextEncoder().encode(content)
    // A view into a larger buffer, as a pooled Node Buffer or a subarray is
    const framed = new Uint8Array(bytes.length + 16)
    framed.set(bytes, 8)
    const view = framed.subarray(8, 8 + bytes.length)

    const meta = schemaMeta()
      .id('https://example.com/attestation/resolver-uint8array-view')
      .version('1.0.0')
      .rulebookURI('https://example.com/rulebook.md')
      .rulebookIntegrity(RULEBOOK_INTEGRITY)
      .attestationLoS('iso_18045_basic')
      .bindingType('key')
      .addSchemaUri(
        schemaUri()
          .format('dc+sd-jwt')
          .uri('https://example.com/sd-jwt.json')
          .integrity(withSri(content))
          .meta({ vct: 'eu.example.1' })
          .build()
      )
      .build()

    const result = await resolveSchemaReferences({
      schemaMeta: meta,
      verifyIntegrity: true,
      resolve: async () => ({ content: view }),
    })

    expect(result[0].rawSchema).toEqual(JSON.parse(content))
  })

  it('verifies integrity over the bytes of a pooled Node.js Buffer', async () => {
    const content = '{"type":"object","properties":{"family_name":{"type":"string"}}}'
    // Buffer.from() of a short string returns a view into a shared pool
    const pooled = Buffer.from(content, 'utf8')

    const meta = schemaMeta()
      .id('https://example.com/attestation/resolver-pooled-buffer')
      .version('1.0.0')
      .rulebookURI('https://example.com/rulebook.md')
      .rulebookIntegrity(RULEBOOK_INTEGRITY)
      .attestationLoS('iso_18045_basic')
      .bindingType('key')
      .addSchemaUri(
        schemaUri()
          .format('dc+sd-jwt')
          .uri('https://example.com/sd-jwt.json')
          .integrity(withSri(content))
          .meta({ vct: 'eu.example.1' })
          .build()
      )
      .build()

    const result = await resolveSchemaReferences({
      schemaMeta: meta,
      verifyIntegrity: true,
      resolve: async () => ({ content: pooled }),
    })

    expect(pooled.byteLength).toBeLessThan(pooled.buffer.byteLength)
    expect(result[0].rawSchema).toEqual(JSON.parse(content))
  })

  it('throws when the bytes of a Uint8Array view differ from the integrity, even if its buffer matches', async () => {
    const pinned = '{"inner":{"type":"object"}}'
    const bytes = new TextEncoder().encode(pinned)
    const innerStart = pinned.indexOf('{', 1)
    const view = bytes.subarray(innerStart, bytes.length - 1)

    const meta = schemaMeta()
      .id('https://example.com/attestation/resolver-uint8array-view-mismatch')
      .version('1.0.0')
      .rulebookURI('https://example.com/rulebook.md')
      .rulebookIntegrity(RULEBOOK_INTEGRITY)
      .attestationLoS('iso_18045_basic')
      .bindingType('key')
      .addSchemaUri(
        schemaUri()
          .format('dc+sd-jwt')
          .uri('https://example.com/sd-jwt.json')
          .integrity(withSri(pinned))
          .meta({ vct: 'eu.example.1' })
          .build()
      )
      .build()

    await expect(
      resolveSchemaReferences({
        schemaMeta: meta,
        verifyIntegrity: true,
        resolve: async () => ({ content: view }),
      })
    ).rejects.toThrow('schemaURIs[0].integrity mismatch')
  })
})
