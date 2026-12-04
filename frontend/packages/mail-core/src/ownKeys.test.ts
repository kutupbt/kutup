// @vitest-environment node
import { firstMasterKeys } from '@kutup/crypto/masterKeys'
import { toBase64 } from '@kutup/crypto/base64'
import { beforeEach, describe, expect, it, vi } from 'vitest'
vi.mock('../../crypto/src/rustWasm', async () => {
  const [{ readFile }, module] = await Promise.all([
    import('node:fs/promises'),
    import('../../../wasm/crypto-mail-wasm/kutup_crypto_wasm.js'),
  ])
  const wasm = await readFile(new URL('../../../wasm/crypto-mail-wasm/kutup_crypto_wasm_bg.wasm', import.meta.url))
  await module.default({ module_or_path: wasm })
  return { getCryptoWasm: () => Promise.resolve(module), getMailCryptoWasm: () => Promise.resolve(module), MailRuntimeMissingError: class extends Error {} }
})
vi.mock('@kutup/session/client', () => ({ default: {} }))

import { generateMailAddressKey, MAIL_KEY_FLAGS, signMailKeyList } from '@kutup/crypto'
import { resetRevisionGuardsForTesting } from '@kutup/crypto/revisionGuard'
import { checkedAddresses, missingKeys, OwnKeyListRolledBack } from './keyList'
import { randomBytes } from '@kutup/crypto/random'
import { asIdentityRoot, testRoots } from '@kutup/crypto/accountRoots.testing'

const both = MAIL_KEY_FLAGS.notCompromised | MAIL_KEY_FLAGS.notObsolete
const BINDING = crypto.randomUUID()

/** An address row as the server lists it, with its key and the list the account signed (sequence `sequence`). */
async function ownRow(masterKey: Uint8Array, address: string, sequence = 1, listed = address) {
  const key = await generateMailAddressKey(firstMasterKeys(masterKey), BINDING, address)
  // The tests' identity root is the same bytes as the master key.
  const list = await signMailKeyList(asIdentityRoot(toBase64(masterKey)), {
    address: listed,
    sequence,
    // A later list follows one before it (any hash will do here).
    ...(sequence > 1 ? { previousHash: String(sequence).repeat(64) } : {}),
    issuedAt: '2026-10-20T00:00:00Z',
    keys: [{ fingerprint: key.fingerprint, sha256Fingerprint: key.sha256Fingerprint, primary: true, flags: both }],
  })
  return {
    key,
    row: {
      id: address,
      address,
      state: 'active' as const,
      keys: [{ fingerprint: key.fingerprint, sha256Fingerprint: key.sha256Fingerprint, publicKey: key.publicKey, privateKeyEnvelope: key.envelope, primary: true, flags: both }],
      keyList: { data: list.data, signature: list.signature },
    },
  }
}

// A fresh device for each test: no list seen yet.
beforeEach(() => resetRevisionGuardsForTesting())

describe('the account’s own addresses, checked against its own authority', () => {
  const masterKey = randomBytes(32)
  const session = { masterKeys: firstMasterKeys(masterKey), roots: testRoots(masterKey), accountId: 'me', envelopeBinding: BINDING }

  it('names a key the account only when its public key has the signed fingerprints', async () => {
    const { row } = await ownRow(masterKey, 'ada@kutup.test')
    const [checked] = await checkedAddresses(session, [row])
    expect(checked.verifiedList?.sequence).toBe(1)
    expect(checked.keys[0].listed).toBe(true)
    expect(missingKeys(checked)).toEqual([])
    // The server swaps in a key of its own under the signed fingerprints.
    const other = await generateMailAddressKey(firstMasterKeys(randomBytes(32)), BINDING, 'ada@kutup.test')
    const [swapped] = await checkedAddresses(session, [{ ...row, keys: [{ ...row.keys[0], publicKey: other.publicKey }] }])
    expect(swapped.keys[0].listed).toBe(false)
    expect(missingKeys(swapped).map((entry) => entry.fingerprint)).toEqual([row.keys[0].fingerprint])
  })

  it('trusts no list another account signed, nor one for another address', async () => {
    const { row } = await ownRow(randomBytes(32), 'bob@kutup.test')
    expect((await checkedAddresses(session, [row]))[0].verifiedList).toBeNull()
    const { row: elsewhere } = await ownRow(masterKey, 'adal2@kutup.test', 1, 'grace@kutup.test')
    const [checked] = await checkedAddresses(session, [elsewhere])
    expect(checked.verifiedList).toBeNull()
    expect(checked.keys[0].listed).toBe(false)
  })

  it('refuses a list older than one this device has seen', async () => {
    const { row: newer } = await ownRow(masterKey, 'lin@kutup.test', 3)
    await checkedAddresses(session, [newer])
    const { row: older } = await ownRow(masterKey, 'lin@kutup.test', 2)
    expect((await checkedAddresses(session, [older]))[0].verifiedList).toBeNull()
    await expect(checkedAddresses(session, [older], { strict: true })).rejects.toBeInstanceOf(OwnKeyListRolledBack)
  })

  it('counts each authority on its own: another incarnation starts its own count', async () => {
    const { row: seen } = await ownRow(masterKey, 'max@kutup.test', 5)
    await checkedAddresses(session, [seen])
    // After a reset the account has another master key, so another authority: its
    // first list at sequence 1 is no rollback of the old one's 5.
    const reset = randomBytes(32)
    const { row: fresh } = await ownRow(reset, 'max@kutup.test', 1)
    const [checked] = await checkedAddresses({ masterKeys: firstMasterKeys(reset), roots: testRoots(reset), accountId: 'me', envelopeBinding: BINDING }, [fresh], { strict: true })
    expect(checked.verifiedList?.sequence).toBe(1)
    // The old authority's count still stands.
    const { row: older } = await ownRow(masterKey, 'max@kutup.test', 4)
    await expect(checkedAddresses(session, [older], { strict: true })).rejects.toBeInstanceOf(OwnKeyListRolledBack)
  })
})
