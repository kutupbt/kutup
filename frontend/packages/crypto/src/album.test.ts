// @vitest-environment node
import { describe, expect, it, vi } from 'vitest'

vi.mock('./rustWasm', async () => {
  const [{ readFile }, module] = await Promise.all([
    import('node:fs/promises'),
    import('../../../wasm/crypto-wasm/kutup_crypto_wasm.js'),
  ])
  const wasm = await readFile(new URL(
    '../../../wasm/crypto-wasm/kutup_crypto_wasm_bg.wasm',
    import.meta.url,
  ))
  await module.default({ module_or_path: wasm })
  return { getCryptoWasm: async () => module }
})

import { openAlbumFileKeyV1, openAlbumRecordV1, sealAlbumFileKeyV1, sealAlbumRecordV1 } from './album'

const fileKey = new Uint8Array(32).fill(0x55)
const albumKey = new Uint8Array(32).fill(0x77)
const at = { fileId: '11111111-1111-4111-8111-111111111111', albumId: '22222222-2222-4222-8222-222222222222', albumEpoch: 2, generation: 3 }

describe('a photo in an album', () => {
  it('opens only as its file, album, epoch and generation', async () => {
    const sealed = await sealAlbumFileKeyV1(fileKey, albumKey, at)
    expect(await openAlbumFileKeyV1(sealed, albumKey, at)).toEqual(fileKey)
    await expect(openAlbumFileKeyV1(sealed, albumKey, { ...at, albumEpoch: 1 })).rejects.toThrow()
    await expect(openAlbumFileKeyV1(sealed, albumKey, { ...at, generation: 4 })).rejects.toThrow()
    await expect(openAlbumFileKeyV1(sealed, albumKey, { ...at, albumId: at.fileId })).rejects.toThrow()
  })
})

describe("an album's record", () => {
  const where = { albumId: at.albumId, ownerId: '0b6b5e0c-4c1e-4b8e-9c2d-6a1f3e5d7c9b', epoch: 2, revision: 3 }

  it('opens only as its album, owner, epoch and revision', async () => {
    const record = { coverFileId: at.fileId, order: 'added' as const }
    const sealed = await sealAlbumRecordV1(record, albumKey, where)
    expect(await openAlbumRecordV1(sealed, albumKey, where)).toEqual({ v: 1, ...record })
    await expect(openAlbumRecordV1(sealed, albumKey, { ...where, epoch: 1 })).rejects.toThrow()
    await expect(openAlbumRecordV1(sealed, albumKey, { ...where, revision: 4 })).rejects.toThrow()
    await expect(openAlbumRecordV1(sealed, albumKey, { ...where, ownerId: at.fileId })).rejects.toThrow()
    await expect(openAlbumRecordV1(sealed, fileKey, where)).rejects.toThrow()
  })

  it('refuses a cover that is not a file id', async () => {
    await expect(sealAlbumRecordV1({ coverFileId: 'x', order: 'newest' }, albumKey, where)).rejects.toThrow()
  })
})
