import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('..', import.meta.url))
// The runtime to check: `crypto` (default), `crypto-mail` (the same with
// Mail's OpenPGP) or `crypto-calendar` (with OpenPGP and calendars). Every
// other vector runs on all three; OpenPGP only on the last two, calendars
// only on the last, and the others must carry none of them.
const build = process.argv[2] ?? 'crypto'
assert.ok(['crypto', 'crypto-mail', 'crypto-calendar'].includes(build), `unknown build ${build}`)
const modulePath = new URL(
  `../frontend/wasm/${build}-wasm/kutup_crypto_wasm.js`,
  import.meta.url,
)
const wasmPath = `${root}/frontend/wasm/${build}-wasm/kutup_crypto_wasm_bg.wasm`
const crypto = await import(modulePath)
const wasm = await readFile(wasmPath)
await crypto.default({ module_or_path: wasm })
/**
 * The account's master keys as a page holds them (`session.masterKeys`,
 * Rust `MasterKeys::encode`, base64): `KUTPMKS1`, a count (u16), then each
 * generation (u32) and key, newest first. `keys` are base64, the current one
 * first; the oldest is generation 1.
 */
function masterKeySet(...keys) {
  const out = [Buffer.from('KUTPMKS1'), Buffer.from([keys.length >> 8, keys.length & 0xff])]
  keys.forEach((key, i) => {
    const generation = Buffer.alloc(4)
    generation.writeUInt32BE(keys.length - i)
    out.push(generation, Buffer.from(key, 'base64'))
  })
  return Buffer.concat(out).toString('base64')
}

const vectors = JSON.parse(
  await readFile(`${root}/crates/kutup-crypto/tests/vectors/crypto.json`, 'utf8'),
)

const entropy = Buffer.from(Uint8Array.from({ length: 32 }, (_, index) => index)).toString('base64')
assert.equal(
  crypto.deriveRecoveryAuthProof(entropy, '0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90'),
  '9+S40O1nRFJnEpXLF5JpDBgQMjCVs4EHBQMwgxfmzLA=',
)
// Only a key binding: an address, another case or padding is refused.
for (const binding of ['alice@example.com', '0B9F4C0E-6A51-4D2F-9A33-5E1F6C7D8E90', ' 0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90']) {
  assert.throws(() => crypto.deriveRecoveryAuthProof(entropy, binding), /key binding/)
}
assert.throws(
  () => crypto.deriveRecoveryAuthProof('AA==', 'alice@example.com'),
  /32 bytes/,
)

assert.deepEqual(
  crypto.deriveAccountIdentityKeys('AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='),
  {
    authorityPublicKey: 'eYfen0GgcbJ7PEdEgpsPFRSB9Mi55ZfV+O7e6/P1Kfw=',
    authorityKeyId: '19c53cf8e1cf6790e78bd859ad391db080cc5b3fec885eb345e76b664ce694d3',
    incarnationId: '52d7989c9e0b29849cda0fad9f8fabcdd48b7512626889c3f2c79943777b6879',
    driveXwingPublicKey: '+cBVrhuiBqGFRLgUvYAa/Lgir2BEK+ER/Cs/FghMcIQ6iwRalwqcQTVPjUW3vwtKTFh9agBnqjaN1ulXo5dITiy4o7PIZQyFJ6VifgiNjQc6Cni0bLPL66UDKpZQG8isTsPDFHdwyMgqOtM6hjZ0PZh0YjyxNMCkJ4EBl9weqFfLABDC25qeQ0ZdRabEtlLO6pWA0MVsDjm8gaWO3xxhjAwOx7K8RvuKm6KjAAvIuKw0SmSO20weDFNzxIyEF7QJKtKCjTwL1DAvu5kSv0l/6kld8Pd0x7xSn5ONg0Jq2JUSVAplohEE7onPSaKs2RIRFACSSCMxjQdMYCM42dk/2ux66bFnZEPKtgiaQyvCjec7wPatF2tFLJqu0JkIhoxFZhYf7ScGz+gmIVdCSKYkKIVVLTdaQ0VFRMVFVARabmu+y+FfjKwD7AyTiYCoh2wlHFwWlSKVUZgHpfBHyhABSKtK1zCfSIJy5PEza0Z3grPMvnVQAIsCsEctmmGuORU9LIB/VVeEIdG6HJhDK+R4ladkc9muK2U9nIACbSCU+pnNh2tVKwCG85Cv/6UdATMWIatk/sR6raJX3OCpQKRIssmK6Qi3NZEZeaUr1hy3tuyTi9BafmJpi9kxuviACQoOJpEUBQsCQgspcCtBCYXJ+0qKdHWmvAVfR6xGghiTBcacwAYDDzievtkc/zyjGUoAuhrMOkVINBWV6IMtPKsWLhhSxMeXFph+aNmzAGO6LUgomTuHYMcp5JxaX0q2DBUoj/lgiNcUR6gpBBB+WIgmiYQ1guVwqqZqd4cCPQMV8dCdqczExGxFIDEL1wAwgtka1DkmgyQm15bAr2WfJYA7+aKxQQUhxXtBxWsXWMobk2Rid+mLNQahfvgDrpA0c6mLTQc9OepiqCYZ4Xp6VOp2L3kFCiEwu/odX2SXzzKc2iohssAcfgBBizt/Z4W1hud0rAJ/QUC4E5htCbE2BQjGcvccf0aS2LDApsQGQWdYfjRyy8y9oZwS7vatZ1SImNur15U8BCS4WhHNw6uitIuvvWDD1CG9ceUOASMmUvzIapIczno6AMp0Zsk28xSXp/CfrGA0ZKs1YGhYq5KjarHBT2Kw5ONfB3bLkll1EAVcDCwm7Lu059utmuDO2CBUGoc3HzixZLhrZmKjwSNDLhO8Q1kqbMQsw/gZzCGoxAoZlOK/EueySvNeGzkbo1QBs5oWSoBfhUFNySmrLiQaDzBDmLIsxRKQibedu1nFXWEV0KlSZKsSZ3hns3okLpsJ+FhcXmBD/5ihInEtJkyHo6d8+Ganw0KkfHQURjxqHqy4Q+MvLyq/z4YdK5fIkoGir9pKp9yJwAgQnSGva5wI/Ei3ZPi+O2BjZgtXN3LFjIVP+5dofrMotdYx3GI8piTINnzLe6aggCgSBnRMp0NMMVmWslJHqRNQNJcdT2RtdFhxJ0qEd1o3vSZp3KYy3gKagpqOP/YdYfFZYhmvAYeABHcrQ5yVRIcSHZVv7+SXbqLLeZCFPYw+8+F+SmlRkjSNGVG8XUCK0v/Cdj4OriQKjLu5oVhE3gchf+XCbYJgXPLv1lJNyYidOLY+8Rlukf/Iw6XqdZwvEYf8y+83c3EFubqhEw==',
    driveXwingPrivateKey: '3AcU81D8HUFAQ1oF/fBU9D0KS9NMVyS92HQhJvaGusg=',
    driveSigningPublicKey: 'q7EjHuex0qgzED93MUSVrAKqBU7mfJY48zjVt8xsp1c=',
  },
)

const envelopePlaintext = Buffer.alloc(32, 0x42).toString('base64')
const envelopeKey = Buffer.alloc(32, 0x24).toString('base64')
const accountEnvelope = crypto.sealAccountRecord(envelopePlaintext, envelopeKey, 1, 1, '0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90')
assert.equal(crypto.openAccountRecord(accountEnvelope, envelopeKey, 1, '0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90'), envelopePlaintext)
assert.throws(
  () => crypto.openAccountRecord(accountEnvelope, envelopeKey, 2, '0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90'),
  /authentication failed/,
)
assert.throws(
  () => crypto.openAccountRecord(accountEnvelope, envelopeKey, 1, '1c9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e91'),
  /authentication failed/,
)
// Exactly a key binding: an address, another case or padding is refused on
// seal and open.
for (const binding of ['alice@example.com', '0B9F4C0E-6A51-4D2F-9A33-5E1F6C7D8E90', ' 0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90 ']) {
  assert.throws(() => crypto.sealAccountRecord(envelopePlaintext, envelopeKey, 1, 1, binding), /binding/)
  assert.throws(() => crypto.openAccountRecord(accountEnvelope, envelopeKey, 1, binding), /binding/)
}

// The revision guard's store (Rust revision_guard): entries named by a keyed
// hash, revisions account records bound to their entry and the account's key
// binding.
const guardBinding = '0b6b5e0c-4c1e-4b8e-9c2d-6a1f3e5d7c9b'
const guardKeys = new crypto.RevisionGuardKeys(masterKeySet(Buffer.alloc(32, 0x31).toString('base64')), Buffer.alloc(32, 0x31).toString('base64'), guardBinding)
const guardEntry = guardKeys.entryId('contact', 'ayse@example.com')
assert.match(guardEntry, /^[0-9a-f]{64}$/)
const guardSealed = guardKeys.sealSeen(guardEntry, 1791633600000)
assert.equal(guardKeys.openSeen(guardEntry, guardSealed), 1791633600000)
assert.throws(() => guardKeys.openSeen(guardKeys.entryId('contact', 'bob@example.com'), guardKeys.sealSeen(guardEntry, 5)))
assert.notEqual(new crypto.RevisionGuardKeys(masterKeySet(Buffer.alloc(32, 0x32).toString('base64')), Buffer.alloc(32, 0x32).toString('base64'), guardBinding).entryId('contact', 'ayse@example.com'), guardEntry)
// Another account's key binding under the same master key opens nothing.
const reboundGuard = new crypto.RevisionGuardKeys(masterKeySet(Buffer.alloc(32, 0x31).toString('base64')), Buffer.alloc(32, 0x31).toString('base64'), '7d3f1a2b-9c4e-4f6a-8b1d-2e5c7a9f0b3d')
assert.throws(() => reboundGuard.openSeen(guardEntry, guardSealed))
assert.throws(() => new crypto.RevisionGuardKeys(masterKeySet(Buffer.alloc(32, 0x31).toString('base64')), Buffer.alloc(32, 0x31).toString('base64'), 'aci:x@example.com'))

// The object-id key names the entries, not the master key (docs/plans/identity-root.md).
assert.notEqual(
  new crypto.RevisionGuardKeys(masterKeySet(Buffer.alloc(32, 0x31).toString('base64')), Buffer.alloc(32, 0x33).toString('base64'), guardBinding).entryId('contact', 'ayse@example.com'),
  guardEntry,
)
assert.equal(
  new crypto.RevisionGuardKeys(masterKeySet(Buffer.alloc(32, 0x34).toString('base64')), Buffer.alloc(32, 0x31).toString('base64'), guardBinding).entryId('contact', 'ayse@example.com'),
  guardEntry,
)

// The account's stored roots (Rust account_roots): made, sealed, opened, and
// refused when the newest identity root is not the registered authority's.
{
  const rootsMaster = Buffer.alloc(32, 0x41).toString('base64')
  const made = crypto.sealAccountRoots(masterKeySet(rootsMaster), guardBinding, null)
  assert.equal(made.envelopes.length, 5)
  const authority = crypto.deriveAccountIdentityKeys(made.roots.identityRoot).authorityPublicKey
  const opened = crypto.openAccountRoots(masterKeySet(rootsMaster), guardBinding, [...made.envelopes].reverse(), authority)
  assert.deepEqual({ ...opened }, { ...made.roots })
  const resealed = crypto.sealAccountRoots(masterKeySet(rootsMaster), '7d3f1a2b-9c4e-4f6a-8b1d-2e5c7a9f0b3d', made.roots)
  assert.deepEqual({ ...resealed.roots }, { ...made.roots })
  assert.deepEqual({ ...crypto.openAccountRoots(masterKeySet(rootsMaster), '7d3f1a2b-9c4e-4f6a-8b1d-2e5c7a9f0b3d', resealed.envelopes, authority) }, { ...made.roots })
  const other = crypto.deriveAccountIdentityKeys(Buffer.alloc(32, 0x42).toString('base64')).authorityPublicKey
  assert.throws(() => crypto.openAccountRoots(masterKeySet(rootsMaster), guardBinding, made.envelopes, other), /identityRootMismatch/)
  assert.throws(() => crypto.openAccountRoots(masterKeySet(rootsMaster), guardBinding, made.envelopes.slice(1), authority))
  assert.throws(() => crypto.openAccountRoots(masterKeySet(Buffer.alloc(32, 0x43).toString('base64')), guardBinding, made.envelopes, authority))
}

// A device's local chain pins (Rust local_chain_pin): named by a keyed hash,
// each an account record bound to its entry and the account's key binding.
const chainPins = new crypto.LocalChainPins(masterKeySet(Buffer.alloc(32, 0x31).toString('base64')), Buffer.alloc(32, 0x31).toString('base64'), guardBinding)
const pinEntry = chainPins.entryId('photos-library', 'aa'.repeat(32))
assert.match(pinEntry, /^[0-9a-f]{64}$/)
assert.notEqual(pinEntry, guardKeys.entryId('photos-library', 'aa'.repeat(32)))
const pinSealed = chainPins.sealPin(pinEntry, '18446744073709551615', 'ab'.repeat(32))
assert.deepEqual({ ...chainPins.openPin(pinEntry, pinSealed) }, { revision: '18446744073709551615', digestHex: 'ab'.repeat(32) })
assert.throws(() => chainPins.openPin(chainPins.entryId('photos-library', 'bb'.repeat(32)), pinSealed))
assert.throws(() => new crypto.LocalChainPins(masterKeySet(Buffer.alloc(32, 0x31).toString('base64')), Buffer.alloc(32, 0x31).toString('base64'), '7d3f1a2b-9c4e-4f6a-8b1d-2e5c7a9f0b3d').openPin(pinEntry, pinSealed))
assert.throws(() => guardKeys.openSeen(pinEntry, pinSealed))
assert.throws(() => chainPins.sealPin(pinEntry, '01', 'ab'.repeat(32)))
assert.throws(() => chainPins.sealPin(pinEntry, '1', 'AB'.repeat(32)))

// The account roots' record vectors (purposes 4, 10, 19, 20 and 5) open through
// openAccountRoots, the only path that hands them to JavaScript, to the
// vectors' plaintexts; the authority they must give is the identity root's.
{
  const records = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/account-record-v1.json`, 'utf8'))
  const byPurpose = new Map(records.purposes.map((p) => [p.purpose, p]))
  // Identity, Drive, group pseudonym and call-link roots, then the object-id key.
  const rootPurposes = [4, 10, 19, 20, 5]
  const authority = crypto.deriveAccountIdentityKeys(byPurpose.get(4).plaintext).authorityPublicKey
  const opened = crypto.openAccountRoots(
    masterKeySet(records.key),
    records.binding,
    rootPurposes.map((purpose) => byPurpose.get(purpose).envelope),
    authority,
  )
  assert.deepEqual(
    [opened.identityRoot, opened.driveRoot, opened.pseudonymRoot, opened.callLinkRoot, opened.objectIdKey],
    rootPurposes.map((purpose) => byPurpose.get(purpose).plaintext),
  )
  assert.deepEqual(
    [opened.identityGeneration, opened.driveGeneration, opened.pseudonymGeneration, opened.callLinkGeneration, opened.objectIdGeneration],
    // Each generation is the record's object, u32 big-endian.
    rootPurposes.map((purpose) => Buffer.from(byPurpose.get(purpose).objectId, 'base64').readUInt32BE(0)),
  )
}

// The shared envelope vectors: every purpose's envelope is well formed, and
// every refused one is refused here as in Rust (malformed ones by inspect;
// the rest, for the purposes the generic API opens, by open).
const envelopeVectors = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/account-record-v1.json`, 'utf8'))
// The password and recovery wraps and the Chat backup root.
const genericPurposes = new Set([1, 2, 13])
for (const p of envelopeVectors.purposes) {
  assert.deepEqual(crypto.inspectAccountRecord(p.envelope), { purpose: p.purpose, generation: 1 })
  if (genericPurposes.has(p.purpose)) {
    assert.equal(crypto.openAccountRecord(p.envelope, envelopeVectors.key, p.purpose, envelopeVectors.binding), p.plaintext)
  } else {
    // Mail keys, Pass vault secrets, organization keys, contact cards, mail
    // names and identity pins open only through their typed APIs (the Rust
    // vector test opens every purpose's; test-pass-wasm.mjs and the typed
    // tests below open theirs): the generic path refuses even a well-formed
    // one, so it never hands such a secret to JavaScript.
    assert.throws(() => crypto.openAccountRecord(p.envelope, envelopeVectors.key, p.purpose, envelopeVectors.binding))
  }
  for (const refused of p.refused) {
    if (refused.step === 'inspect') assert.throws(() => crypto.inspectAccountRecord(refused.envelope), refused.why)
    if (refused.step === 'open') assert.equal(crypto.inspectAccountRecord(refused.envelope).purpose, p.purpose, refused.why)
    // Either refused well formed (another purpose's record) or malformed:
    // never this purpose's record.
    if (refused.step === 'inspect-or-open') {
      let inspected = null
      try { inspected = crypto.inspectAccountRecord(refused.envelope) } catch { /* malformed */ }
      if (inspected) assert.notEqual(inspected.purpose, p.purpose, refused.why)
    }
    if (genericPurposes.has(p.purpose)) {
      assert.throws(() => crypto.openAccountRecord(refused.envelope, envelopeVectors.key, p.purpose, envelopeVectors.binding), refused.why)
    }
  }
}

const driveEnvelope = crypto.sealDriveEnvelope(
  Buffer.from('projects').toString('base64'),
  Buffer.alloc(32, 0x33).toString('base64'),
  2,
  7,
  11n,
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
)
assert.equal(
  crypto.openDriveEnvelope(
    driveEnvelope,
    Buffer.alloc(32, 0x33).toString('base64'),
    2,
    7,
    11n,
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
  ),
  Buffer.from('projects').toString('base64'),
)
assert.throws(
  () => crypto.openDriveEnvelope(
    driveEnvelope,
    Buffer.alloc(32, 0x33).toString('base64'),
    2,
    7,
    12n,
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
  ),
  /authentication failed/,
)

// Names and metadata are padded to 256-byte buckets (Rust owns the policy).
{
  const v = vectors.driveEnvelope
  const args = [v.rootKey, v.purpose, v.epoch, BigInt(v.revision), v.objectId, v.parentId]
  assert.equal(crypto.openDriveEnvelope(v.envelope, ...args), v.plaintext)
  for (const bad of v.invalidPadding) assert.throws(() => crypto.openDriveEnvelope(bad, ...args))
  for (const bad of v.invalidSealedLength) assert.throws(() => crypto.openDriveEnvelope(bad, ...args))
  for (const limit of v.limits) {
    const plain = Buffer.alloc(limit.len, 0x61).toString('base64')
    const limitArgs = [v.rootKey, limit.purpose, v.epoch, BigInt(v.revision), v.objectId, v.parentId]
    if (limit.sealedLen === undefined) {
      assert.throws(() => crypto.sealDriveEnvelope(plain, ...limitArgs))
    } else {
      const sealed = crypto.sealDriveEnvelope(plain, ...limitArgs)
      assert.equal(Buffer.from(sealed, 'base64').length, limit.sealedLen)
      assert.equal(crypto.openDriveEnvelope(sealed, ...limitArgs), plain)
    }
  }
}

// A link to one file: purpose 11, epoch = the file key's generation.
{
  const fileKey = Buffer.alloc(32, 0x55).toString('base64')
  const linkKey = Buffer.alloc(32, 0x66).toString('base64')
  const file = '11111111-1111-4111-8111-111111111111'
  const owner = '22222222-2222-4222-8222-222222222222'
  const wrapped = crypto.sealDriveEnvelope(fileKey, linkKey, 11, 3, 1n, file, owner)
  assert.equal(crypto.openDriveEnvelope(wrapped, linkKey, 11, 3, 1n, file, owner), fileKey)
  assert.throws(() => crypto.openDriveEnvelope(wrapped, linkKey, 11, 4, 1n, file, owner), /authentication failed/)
  assert.throws(() => crypto.openDriveEnvelope(wrapped, linkKey, 5, 3, 1n, file, owner), /authentication failed/)
}

// The account's own copies under its Drive root (docs/plans/identity-rotation.md
// §3): an owned folder's key (purpose 1) and a link's key (purpose 9), the
// root's generation in the revision slot; only their typed exports seal them.
{
  const v = vectors.driveOwnerKeys
  const folderArgs = [v.driveRoot, v.driveRootGeneration, v.collectionId, v.ownerAccountId, v.collectionEpoch]
  const linkArgs = [v.driveRoot, v.driveRootGeneration, v.linkId, v.ownerAccountId]
  assert.equal(crypto.openOwnerCollectionKey(v.collectionKeyEnvelope, ...folderArgs), v.collectionKey)
  assert.equal(crypto.openOwnerLinkKey(v.linkKeyEnvelope, ...linkArgs), v.linkKey)
  assert.equal(crypto.openOwnerCollectionKey(crypto.sealOwnerCollectionKey(v.collectionKey, ...folderArgs), ...folderArgs), v.collectionKey)
  assert.equal(crypto.openOwnerLinkKey(crypto.sealOwnerLinkKey(v.linkKey, ...linkArgs), ...linkArgs), v.linkKey)
  // The same root at another generation, or another epoch: refused.
  assert.throws(() => crypto.openOwnerCollectionKey(v.collectionKeyEnvelope, v.driveRoot, 1, v.collectionId, v.ownerAccountId, v.collectionEpoch))
  assert.throws(() => crypto.openOwnerCollectionKey(v.collectionKeyEnvelope, v.driveRoot, v.driveRootGeneration, v.collectionId, v.ownerAccountId, v.collectionEpoch + 1))
  assert.throws(() => crypto.openOwnerLinkKey(v.linkKeyEnvelope, v.driveRoot, 0, v.linkId, v.ownerAccountId), /never 0/)
  // The generic export refuses both purposes.
  for (const purpose of [1, 9]) {
    assert.throws(
      () => crypto.sealDriveEnvelope(v.collectionKey, v.driveRoot, purpose, 1, 1n, v.collectionId, v.ownerAccountId),
      /typed export/,
    )
    assert.throws(
      () => crypto.openDriveEnvelope(v.collectionKeyEnvelope, v.driveRoot, purpose, v.collectionEpoch, BigInt(v.driveRootGeneration), v.collectionId, v.ownerAccountId),
      /typed export/,
    )
  }
}

// Names: a folder's hash key from its first key; the top level's from the
// Drive root.
{
  const v = vectors.driveNames
  assert.equal(crypto.driveFolderHashKey(v.firstFolderKey, v.collectionId), v.hashKey)
  assert.equal(crypto.driveTopLevelHashKey(v.driveRoot), v.topLevelHashKey)
}

// A photo in an album: purpose 12, epoch = the album's epoch, revision = the generation.
{
  const fileKey = Buffer.alloc(32, 0x55).toString('base64')
  const albumKey = Buffer.alloc(32, 0x77).toString('base64')
  const file = '11111111-1111-4111-8111-111111111111'
  const album = '22222222-2222-4222-8222-222222222222'
  const wrapped = crypto.sealDriveEnvelope(fileKey, albumKey, 12, 2, 3n, file, album)
  assert.equal(crypto.openDriveEnvelope(wrapped, albumKey, 12, 2, 3n, file, album), fileKey)
  assert.throws(() => crypto.openDriveEnvelope(wrapped, albumKey, 12, 1, 3n, file, album), /authentication failed/)
  assert.throws(() => crypto.openDriveEnvelope(wrapped, albumKey, 3, 2, 3n, file, album), /authentication failed/)
}

const identityMaster = 'AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8='
const collectionKey = Buffer.alloc(32, 0x33).toString('base64')
const epochStatement = crypto.createCollectionEpochStatement(
  identityMaster,
  collectionKey,
  '11111111-1111-4111-8111-111111111111',
  '22222222-2222-4222-8222-222222222222',
  1,
  '',
)
assert.match(
  crypto.verifyCollectionEpochStatement(
    epochStatement,
    crypto.deriveAccountIdentityKeys(identityMaster).authorityPublicKey,
    collectionKey,
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    1,
    '',
  ),
  /^[0-9a-f]{64}$/,
)
assert.throws(
  () => crypto.verifyCollectionEpochStatement(
    epochStatement,
    crypto.deriveAccountIdentityKeys(identityMaster).authorityPublicKey,
    Buffer.alloc(32, 0x34).toString('base64'),
    '11111111-1111-4111-8111-111111111111',
    '22222222-2222-4222-8222-222222222222',
    1,
    '',
  ),
  /authentication failed/,
)

// People by their accounts (docs/plans/account-ids.md): server and id.
const ALICE = { server: 'a.test', accountId: '3f1c9a52-6b7e-4f0e-9d1a-2c3b4d5e6f70' }
const BOB = { server: 'b.test', accountId: '8d2e4b61-0c3a-4e9f-b7d5-6a1f2e3c4d5b' }
const BOB_HERE = { server: 'a.test', accountId: BOB.accountId }
const senderIdentity = crypto.deriveAccountIdentityKeys(
  Buffer.alloc(32, 1).toString('base64'),
)
const recipientIdentity = crypto.deriveAccountIdentityKeys(
  Buffer.alloc(32, 2).toString('base64'),
)
const namedShareEnvelope = crypto.sealNamedShareEnvelope(
  collectionKey,
  Buffer.alloc(32, 1).toString('base64'),
  recipientIdentity.driveXwingPublicKey,
  '11111111-1111-4111-8111-111111111111',
  3,
  ALICE,
  senderIdentity.incarnationId,
  BOB,
  recipientIdentity.incarnationId,
)
assert.equal(
  crypto.openNamedShareEnvelope(
    namedShareEnvelope,
    senderIdentity.driveSigningPublicKey,
    recipientIdentity.driveXwingPrivateKey,
    '11111111-1111-4111-8111-111111111111',
    3,
    ALICE,
    senderIdentity.incarnationId,
    BOB,
    recipientIdentity.incarnationId,
  ),
  collectionKey,
)
assert.throws(
  () => crypto.openNamedShareEnvelope(
    namedShareEnvelope,
    senderIdentity.driveSigningPublicKey,
    recipientIdentity.driveXwingPrivateKey,
    '11111111-1111-4111-8111-111111111111',
    4,
    ALICE,
    senderIdentity.incarnationId,
    BOB,
    recipientIdentity.incarnationId,
  ),
  /authentication failed/,
)

const attachmentId = '11111111-1111-4111-8111-111111111111'
// The Chat attachment ledger: one account record per entity, its id random
// (the chatAttachments scope of the account-records store).
const ledgerMaster = Buffer.alloc(32, 0x33).toString('base64')
const ledgerBinding = '0b6b5e0c-4c1e-4b8e-9c2d-6a1f3e5d7c9b'
const ledgerEntity = Buffer.alloc(32, 0x22).toString('base64url')
const ledgerPlaintext = Buffer.from('canonical ledger entry').toString('base64')
const ledgerEnvelope = crypto.sealChatAttachmentLedger(
  ledgerPlaintext,
  masterKeySet(ledgerMaster),
  ledgerBinding,
  ledgerEntity,
  3,
)
assert.deepEqual(
  crypto.openChatAttachmentLedger(ledgerEnvelope, masterKeySet(ledgerMaster), ledgerBinding, ledgerEntity),
  { plaintext: ledgerPlaintext, revision: 3 },
)
assert.throws(
  () => crypto.openChatAttachmentLedger(ledgerEnvelope, masterKeySet(ledgerMaster), ledgerBinding, Buffer.alloc(32, 0x33).toString('base64url')),
  /authentication failed/,
)
assert.throws(() => crypto.openChatAttachmentLedger(
  ledgerEnvelope, masterKeySet(ledgerMaster), '7d3f1a2b-9c4e-4f6a-8b1d-2e5c7a9f0b3d', ledgerEntity,
))
// Not an id of the scope's form.
assert.throws(() => crypto.sealChatAttachmentLedger(ledgerPlaintext, masterKeySet(ledgerMaster), ledgerBinding, '22222222-2222-4222-8222-222222222222', 1))
// The generic account-record path refuses the purpose.
assert.throws(() => crypto.openAccountRecord(ledgerEnvelope, ledgerMaster, 17, ledgerBinding))

const backupRoot = Buffer.alloc(32, 0x55).toString('base64')
const backupId = '44444444-4444-4444-8444-444444444444'
const backupAuthorization = crypto.createChatBackupSignerAuthorization(
  identityMaster,
  backupRoot,
  backupId,
  1_800_000_000n,
)
const verifiedAuthorization = crypto.verifyChatBackupMetadata(
  backupAuthorization,
  null,
  identityMaster,
  backupRoot,
  backupId,
)
assert.match(verifiedAuthorization.signerAuthorizationDigest, /^[0-9a-f]{64}$/)
assert.equal(verifiedAuthorization.manifestDigest, undefined)

const backupSegment = {
  version: 1,
  records: [{
    type: 'display',
    version: 1,
    recordId: '55555555-5555-4555-8555-555555555555',
    mutationSequence: 1,
    conversation: { kind: 'direct', account: { server: 'b.test', accountId: '00000000-0000-4000-8000-000000000002' } },
    sender: { server: 'a.test', accountId: '00000000-0000-4000-8000-000000000001' },
    senderDeviceId: 1,
    outgoing: true,
    content: {
      version: 1,
      kind: 'text',
      sentAt: '2026-08-11T12:00:00Z',
      seq: '1',
      body: { text: 'protected' },
      text: 'protected',
    },
    timestampMs: 1_800_000_000_000,
    delivered: true,
    tombstone: false,
  }],
}
const canonicalBackupSegment = crypto.encodeChatBackupPlaintext(backupSegment, 2)
assert.deepEqual(
  crypto.decodeChatBackupPlaintext(canonicalBackupSegment, 2),
  backupSegment,
)
// A record type this client doesn't know is kept as it came; a newer
// version is newer than this reader (docs/plans/format-evolution.md).
const backupRecordVectors = JSON.parse(
  await readFile(`${root}/crates/kutup-chat-proto/tests/vectors/chat-backup-records-v1.json`, 'utf8'),
)
const segmentBase64 = Buffer.from(backupRecordVectors.segment).toString('base64')
const decodedRecords = crypto.decodeChatBackupPlaintext(segmentBase64, 2)
assert.deepEqual(decodedRecords.records.map((record) => record.type), backupRecordVectors.types)
assert.equal(crypto.encodeChatBackupPlaintext(decodedRecords, 2), segmentBase64)
for (const bad of backupRecordVectors.invalid) {
  assert.throws(() => crypto.decodeChatBackupPlaintext(Buffer.from(bad).toString('base64'), 2), (error) => !String(error).startsWith('newer format: '))
}
for (const newer of backupRecordVectors.newer) {
  assert.throws(() => crypto.decodeChatBackupPlaintext(Buffer.from(newer).toString('base64'), 2), (error) => String(error).startsWith('newer format: '))
}
const backupOperation = '66666666-6666-4666-8666-666666666666'
const sealedBackupSegment = crypto.sealChatBackupObject(
  canonicalBackupSegment,
  backupRoot,
  crypto.deriveAccountIdentityKeys(identityMaster).incarnationId,
  backupId,
  2,
  backupOperation,
  1,
  1n,
  '0'.repeat(64),
)
assert.equal(
  crypto.openChatBackupObject(
    sealedBackupSegment,
    backupRoot,
    crypto.deriveAccountIdentityKeys(identityMaster).incarnationId,
    backupId,
    2,
    backupOperation,
    1,
    1n,
    '0'.repeat(64),
  ),
  canonicalBackupSegment,
)
const backupManifest = crypto.signChatBackupManifest({
  version: 1,
  backupIncarnationId: backupId,
  suite: 1,
  protectionDomain: 1,
  generation: 1,
  previousManifestDigest: '0'.repeat(64),
  baseObjectId: '77777777-7777-4777-8777-777777777777',
  baseCiphertextBytes: 100,
  baseCiphertextSha256: '11'.repeat(32),
  coveredCursor: 1,
  mediaReferenceSetDigest: '22'.repeat(32),
  signerAuthorizationDigest: verifiedAuthorization.signerAuthorizationDigest,
  createdAtUnix: 1_800_000_001,
  signature: '',
}, backupRoot, crypto.deriveAccountIdentityKeys(identityMaster).incarnationId, backupId)
assert.match(
  crypto.verifyChatBackupMetadata(
    backupAuthorization,
    backupManifest,
    identityMaster,
    backupRoot,
    backupId,
  ).manifestDigest,
  /^[0-9a-f]{64}$/,
)
const backupMedia = crypto.prepareChatBackupMedia(
  backupRoot,
  crypto.deriveAccountIdentityKeys(identityMaster).incarnationId,
  backupId,
  attachmentId,
  10_000n,
)
assert.match(backupMedia.mediaId, /^[0-9a-f]{64}$/)
assert.equal(backupMedia.paddedPlaintextBytes >= 10_000, true)
assert.equal(backupMedia.objectHeader, undefined)

// Local-state envelopes: session-fork payloads (2) and persisted web
// sessions (3) open to the canonical Rust vectors, fail closed on the wrong
// purpose or profile, and the CLI-only purpose is refused.
const localState = vectors.localState
for (const [vector, purpose] of [
  [localState.sessionFork, 2],
  [localState.webSession, 3],
]) {
  assert.equal(
    crypto.openLocalState(vector.envelope, localState.key, purpose, vector.profile),
    vector.plaintext,
  )
  const resealed = crypto.sealLocalState(vector.plaintext, localState.key, purpose, vector.profile)
  assert.notEqual(resealed, vector.envelope, 'nonce must be random')
  assert.equal(
    crypto.openLocalState(resealed, localState.key, purpose, vector.profile),
    vector.plaintext,
  )
}
assert.throws(() =>
  crypto.openLocalState(localState.sessionFork.envelope, localState.key, 2, 'web-chat'),
)
assert.throws(() =>
  crypto.openLocalState(localState.sessionFork.envelope, localState.key, 3, 'web-drive'),
)
assert.throws(
  () => crypto.sealLocalState(localState.sessionFork.plaintext, localState.key, 1, 'default'),
  /not available to web clients/,
)
// Manifest pins (purpose 4): sealed under the key the master key derives,
// only through sealManifestPins/openManifestPins, never a caller's key.
{
  const pins = localState.manifestPins
  const plain = JSON.parse(Buffer.from(pins.plaintext, 'base64').toString('utf8'))
  assert.deepEqual(crypto.openManifestPins(pins.envelope, masterKeySet(pins.masterKey), pins.profile), plain)
  const resealed = crypto.sealManifestPins(plain, masterKeySet(pins.masterKey), pins.profile)
  assert.deepEqual(crypto.openManifestPins(resealed, masterKeySet(pins.masterKey), pins.profile), plain)
  assert.throws(() => crypto.openManifestPins(pins.envelope, masterKeySet(localState.key), pins.profile))
  assert.throws(() => crypto.openManifestPins(pins.envelope, masterKeySet(pins.masterKey), 'web-drive:x'))
  assert.throws(
    () => crypto.sealLocalState(pins.plaintext, localState.key, 4, pins.profile),
    /not available to web clients/,
  )
}

// Thumbnails: the browser seals and opens only thumbnails bound to the
// content revision they show (docs/plans/drive-block-format.md §2): the
// canonical vector opens, and a fresh seal round-trips. One
// opens only as its own variant, file, revision and key generation; the
// generic envelope export refuses the purposes that have typed exports.
const thumb = vectors.thumbnail
const thumbRevision = thumb.revisionId
assert.deepEqual(
  crypto.openThumbnail(thumb.envelope, thumb.variant, thumb.fileKey, thumb.fileId, thumbRevision, thumb.generation),
  { format: 1, width: thumb.width, height: thumb.height, image: thumb.image },
)
const sealedThumb = crypto.sealThumbnail(
  thumb.image, 1, thumb.width, thumb.height, thumb.variant, thumb.fileKey, thumb.fileId, thumbRevision, thumb.generation,
)
assert.deepEqual(
  crypto.openThumbnail(sealedThumb, thumb.variant, thumb.fileKey, thumb.fileId, thumbRevision, thumb.generation),
  { format: 1, width: thumb.width, height: thumb.height, image: thumb.image },
)
assert.notEqual(
  crypto.sealThumbnail(thumb.image, 1, thumb.width, thumb.height, thumb.variant, thumb.fileKey, thumb.fileId, thumbRevision, thumb.generation),
  sealedThumb,
  'nonce must be random',
)
assert.throws(() => crypto.openThumbnail(sealedThumb, 'lg', thumb.fileKey, thumb.fileId, thumbRevision, thumb.generation))
assert.throws(() =>
  crypto.openThumbnail(sealedThumb, thumb.variant, thumb.fileKey, '33333333-3333-4333-8333-333333333333', thumbRevision, thumb.generation),
)
// Drawn from older content: refused under the revision the metadata names now.
assert.throws(() =>
  crypto.openThumbnail(sealedThumb, thumb.variant, thumb.fileKey, thumb.fileId, '44444444-4444-4444-8444-444444444444', thumb.generation),
)
assert.throws(() => crypto.openThumbnail(sealedThumb, thumb.variant, thumb.fileKey, thumb.fileId, thumbRevision, thumb.generation + 1))
assert.throws(
  () => crypto.sealThumbnail(Buffer.from('<svg/>').toString('base64'), 3, 10, 10, 'sm', thumb.fileKey, thumb.fileId, thumbRevision, 1),
  /format/,
)
for (const purpose of [6, 7, 8, 10]) {
  assert.throws(
    () => crypto.sealDriveEnvelope(thumb.image, thumb.fileKey, purpose, 1, 1n, thumb.fileId, thumb.fileId),
    /typed export/,
  )
}

// A rotated folder's keyring: the current key unlocks every older one
// through the signed chain; an older key (a removed member's) does not.
const ring = vectors.collectionKeyring
const ringChain = ring.chain.map((link) => ({
  epoch: link.epoch,
  epochStatement: link.statement,
  previousKeyEnvelope: link.previousKeyEnvelope ?? undefined,
}))
assert.deepEqual(
  crypto.unlockCollectionKeyring(ring.keys.at(-1), ring.collectionId, ring.ownerAccountId, ring.authorityPublicKey, ringChain),
  ring.keys,
)
assert.throws(() =>
  crypto.unlockCollectionKeyring(ring.keys[1], ring.collectionId, ring.ownerAccountId, ring.authorityPublicKey, ringChain),
)
assert.throws(() =>
  crypto.unlockCollectionKeyring(ring.keys.at(-1), ring.collectionId, ring.ownerAccountId, ring.authorityPublicKey, [
    ringChain[0],
    ringChain[2],
  ]),
)
const resealedPrevious = crypto.sealPreviousCollectionKey(ring.keys[1], ring.keys[2], ring.collectionId, ring.ownerAccountId, 3)
assert.deepEqual(
  crypto.unlockCollectionKeyring(ring.keys.at(-1), ring.collectionId, ring.ownerAccountId, ring.authorityPublicKey, [
    ringChain[0],
    ringChain[1],
    { ...ringChain[2], previousKeyEnvelope: resealedPrevious },
  ]),
  ring.keys,
)

// A file's key chain: the current key reaches every older generation; an
// older key (a removed member's) opens nothing newer.
const fileRing = vectors.fileKeyring
const fileGeneration = fileRing.keys.length
fileRing.keys.forEach((key, index) => {
  assert.equal(
    crypto.fileKeyAt(fileRing.keys.at(-1), fileRing.fileId, fileGeneration, fileRing.chain, index + 1),
    key,
  )
})
assert.throws(() => crypto.fileKeyAt(fileRing.keys[1], fileRing.fileId, fileGeneration, fileRing.chain, 1))
assert.throws(() => crypto.fileKeyAt(fileRing.keys.at(-1), fileRing.fileId, fileGeneration, fileRing.chain.slice(1), 2))
const resealedFileKey = crypto.sealPreviousFileKey(fileRing.keys[1], fileRing.keys[2], fileRing.fileId, 3)
assert.equal(
  crypto.fileKeyAt(fileRing.keys.at(-1), fileRing.fileId, fileGeneration, [
    fileRing.chain[0],
    { ...fileRing.chain[1], previousKeyEnvelope: resealedFileKey },
  ], 1),
  fileRing.keys[0],
)

// A single-file share opens only as a file share, for its file and generation.
{
  const owner = crypto.deriveAccountIdentityKeys(Buffer.alloc(32, 1).toString('base64'))
  const reader = crypto.deriveAccountIdentityKeys(Buffer.alloc(32, 2).toString('base64'))
  const fileId = '22222222-2222-4222-8222-222222222222'
  const sealed = crypto.sealFileShareEnvelope(
    Buffer.alloc(32, 0x66).toString('base64'), Buffer.alloc(32, 1).toString('base64'), reader.driveXwingPublicKey,
    fileId, 2, ALICE, owner.incarnationId, BOB_HERE, reader.incarnationId,
  )
  const open = (file, generation) => crypto.openFileShareEnvelope(
    sealed, owner.driveSigningPublicKey, reader.driveXwingPrivateKey,
    file, generation, ALICE, owner.incarnationId, BOB_HERE, reader.incarnationId,
  )
  assert.equal(open(fileId, 2), Buffer.alloc(32, 0x66).toString('base64'))
  assert.throws(() => open(fileId, 3))
  assert.throws(() => crypto.openNamedShareEnvelope(
    sealed, owner.driveSigningPublicKey, reader.driveXwingPrivateKey,
    fileId, 2, ALICE, owner.incarnationId, BOB_HERE, reader.incarnationId,
  ))
}

// A live-location update: the canonical bytes open, a fresh seal round-trips,
// and another stream's id or a tampered byte opens nothing.
const live = vectors.liveLocation
assert.deepEqual(crypto.liveLocationOpen(live.key, live.streamId, live.envelope), { counter: live.counter, ...live.point })
const liveSealed = crypto.liveLocationSeal(live.key, live.streamId, 8, 40.99, 29.02, 5, 1790000000123)
assert.deepEqual(crypto.liveLocationOpen(live.key, live.streamId, liveSealed), { counter: 8, lat: 40.99, lon: 29.02, accuracyM: 5, atMs: 1790000000123 })
assert.throws(() => crypto.liveLocationOpen(live.key, '00'.repeat(16), live.envelope))
assert.throws(() => crypto.liveLocationSeal(live.key, live.streamId, 0, 1, 1, 1, 1))

// Whiteboard assets and collaboration frames sit under the file key.
const assetVector = vectors.asset
assert.equal(
  crypto.openWhiteboardAsset(assetVector.envelope, assetVector.fileKey, assetVector.fileId, assetVector.assetId, assetVector.generation),
  assetVector.plaintext,
)
assert.throws(() =>
  crypto.openWhiteboardAsset(assetVector.envelope, assetVector.fileKey, assetVector.fileId, assetVector.assetId, assetVector.generation + 1),
)
const frameVector = vectors.collabFrame
const openedFrame = crypto.openCollabFrame(frameVector.frame, frameVector.fileKey, frameVector.fileId, frameVector.keyGeneration)
assert.equal(openedFrame.plaintext, frameVector.plaintext)
assert.equal(openedFrame.keyGeneration, frameVector.keyGeneration)
assert.equal(crypto.collabFrameKeyGeneration(frameVector.frame), frameVector.keyGeneration)
assert.throws(() =>
  crypto.openCollabFrame(frameVector.frame, frameVector.fileKey, frameVector.fileId, frameVector.keyGeneration + 1),
)

// The file metadata (FileMetadataV2): canonical, strict, and committing to
// its content.
const metadataVector = vectors.fileMetadata
for (const { input, output } of metadataVector.canonical) {
  assert.equal(crypto.canonicalFileMetadata(input), output)
  assert.equal(crypto.canonicalFileMetadata(output), output)
}
for (const bad of metadataVector.invalid) {
  assert.throws(() => crypto.canonicalFileMetadata(bad), (error) => !String(error).startsWith('newer format: '))
}
// Newer than this reader: refused as such, not as corrupt (format-evolution, rule 5).
for (const newer of metadataVector.newer) {
  assert.throws(() => crypto.canonicalFileMetadata(newer), (error) => String(error).startsWith('newer format: '))
}
const contentHasher = new crypto.ContentHasher()
for (const chunk of metadataVector.contentHash.chunks) contentHasher.update(Buffer.from(chunk, 'base64'))
assert.equal(contentHasher.finish(), metadataVector.contentHash.hash)
assert.throws(() => contentHasher.finish())

const libraryVector = vectors.photosLibrary
const libraryOwner = [masterKeySet(libraryVector.masterKey), libraryVector.binding]
assert.deepEqual(
  crypto.openPhotosLibrary(libraryVector.first.envelope, ...libraryOwner, libraryVector.recordId),
  { plaintext: libraryVector.first.plaintext, revision: 1 },
)
assert.deepEqual(
  crypto.openPhotosLibrary(libraryVector.second.envelope, ...libraryOwner, libraryVector.recordId),
  { plaintext: libraryVector.second.plaintext, revision: 2 },
)
// Another record's id, or another account's key binding, opens nothing.
assert.throws(() => crypto.openPhotosLibrary(libraryVector.first.envelope, ...libraryOwner, Buffer.alloc(32, 0xa2).toString('base64url')))
assert.throws(() => crypto.openPhotosLibrary(libraryVector.first.envelope, masterKeySet(libraryVector.masterKey), '7d3f1a2b-9c4e-4f6a-8b1d-2e5c7a9f0b3d', libraryVector.recordId))
// The generic account-record path refuses the purpose.
assert.throws(() => crypto.openAccountRecord(libraryVector.first.envelope, libraryVector.masterKey, 34, libraryVector.binding))
const resealed = crypto.sealPhotosLibrary(
  JSON.stringify({ v: 1, favourites: ['33333333-3333-4333-8333-333333333333', '22222222-2222-4222-8222-222222222222'], archived: [], hidden: [], albums: [1] }),
  masterKeySet(libraryVector.masterKey), libraryVector.binding, libraryVector.recordId, 3,
)
assert.deepEqual(
  crypto.openPhotosLibrary(resealed, ...libraryOwner, libraryVector.recordId),
  { plaintext: '{"v":1,"favourites":["22222222-2222-4222-8222-222222222222","33333333-3333-4333-8333-333333333333"],"archived":[],"hidden":[],"albums":[1]}', revision: 3 },
)

// What one Drive revision is (docs/plans/drive-block-format.md §2): the
// canonical record opens for exactly its file, revision and generation; a
// fresh seal round-trips; every negative is refused.
{
  const rc = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/revision-content-v1.json`, 'utf8'))
  const open = (envelope, fileId = rc.fileId, revisionId = rc.revisionId, generation = rc.generation) =>
    crypto.openRevisionContent(envelope, rc.fileKey, fileId, revisionId, generation)
  assert.deepEqual({ ...open(rc.envelope) }, rc.content)
  assert.throws(() => open(rc.envelope, '33333333-3333-4333-8333-333333333333'))
  assert.throws(() => open(rc.envelope, rc.fileId, '44444444-4444-4444-8444-444444444444'))
  assert.throws(() => open(rc.envelope, rc.fileId, rc.revisionId, rc.generation + 1))
  for (const negative of rc.negatives) {
    assert.throws(
      () => open(negative.envelope, negative.fileId ?? rc.fileId, negative.revisionId ?? rc.revisionId, negative.generation ?? rc.generation),
      negative.name,
    )
  }
  const fresh = crypto.sealRevisionContent(rc.fileKey, rc.fileId, rc.revisionId, rc.content.manifestSha256, rc.content.size, rc.generation)
  assert.notEqual(fresh, rc.envelope, 'nonce must be random')
  assert.equal(fresh.length, rc.envelope.length, 'one length for every record')
  assert.deepEqual({ ...open(fresh) }, rc.content)
}

// Mail address keys (docs/plans/mail-address-keys.md).
const mailVectors = JSON.parse(
  await readFile(`${root}/crates/kutup-crypto/tests/vectors/mail-address-key-v1.json`, 'utf8'),
)
// OpenPGP (docs/plans/crypto-wasm-split.md): only in `crypto-mail` and
// `crypto-calendar`; the base `crypto` carries none of it.
if (build === 'crypto') {
  for (const name of ['generateMailAddressKey', 'exportMailAddressKey', 'importMailAddressKey', 'inspectMailAddressPublicKey', 'openMailMessage', 'encryptMailMessage', 'generateMailGroupKey', 'openMailGroupMessage', 'encryptMailMessageUnsigned', 'encryptMailPgpUnsigned', 'signMailDetached', 'signMailCleartext', 'signMailCleartextAsGroup', 'signMailDetachedAsGroup', 'encryptMailMessageAsGroup', 'encryptMailPgpAsGroup', 'inspectExternalMailKey', 'describeExternalMailKey', 'describeExternalMailKeyDetails', 'encryptMailPgp', 'verifyMailDetachedSignature', 'verifyMailCleartext', 'armorMailPublicKey', 'verifyMailKeyList', 'verifyMailGroupKeyChain', 'reshareMailGroupSigner', 'newMailGroupSigner', 'makeMailForwarding', 'acceptMailForwarding', 'openForwardedMailMessage']) {
    assert.equal(crypto[name], undefined, `${name} is in the base crypto build`)
  }
} else {
  const mailIdentity = crypto.deriveAccountIdentityKeys(mailVectors.masterKey)
  assert.deepEqual(crypto.inspectMailAddressPublicKey(mailVectors.publicKey, mailVectors.address), {
    fingerprint: mailVectors.fingerprint,
    sha256Fingerprint: mailVectors.sha256Fingerprint,
    createdAt: mailVectors.createdAt,
  })
  assert.throws(() => crypto.inspectMailAddressPublicKey(mailVectors.publicKey, 'bob@kutup.dev'))
  assert.match(crypto.armorMailPublicKey(mailVectors.publicKey), /^-----BEGIN PGP PUBLIC KEY BLOCK-----/)
  const [firstList, secondList] = mailVectors.keyLists
  const verifiedFirst = crypto.verifyMailKeyList(firstList.data, firstList.signature, mailIdentity.authorityPublicKey)
  assert.equal(verifiedFirst.hash, firstList.hash)
  assert.equal(verifiedFirst.sequence, 1)
  const verifiedSecond = crypto.verifyMailKeyList(
    secondList.data, secondList.signature, mailIdentity.authorityPublicKey, firstList.data, firstList.signature,
  )
  assert.equal(verifiedSecond.hash, secondList.hash)
  assert.equal(verifiedSecond.keys.filter((key) => key.primary).length, 1)
  assert.throws(() => crypto.verifyMailKeyList(firstList.data, firstList.signature, mailIdentity.authorityPublicKey, secondList.data, secondList.signature))
  const otherIdentity = crypto.deriveAccountIdentityKeys(Buffer.alloc(32, 0x07).toString('base64'))
  assert.throws(() => crypto.verifyMailKeyList(firstList.data, firstList.signature, otherIdentity.authorityPublicKey))
  // The same list signed again from the browser is byte-identical.
  const resigned = crypto.signMailKeyList(mailVectors.masterKey, {
    address: verifiedFirst.address,
    sequence: 1,
    issuedAt: verifiedFirst.issuedAt,
    keys: verifiedFirst.keys,
  })
  assert.equal(resigned.data, firstList.data)
  assert.equal(resigned.signature, firstList.signature)
  // A fresh key: sealed in WASM, never returned in clear.
  const fresh = crypto.generateMailAddressKey(masterKeySet(mailVectors.masterKey), mailVectors.binding, 'carol@kutup.dev', 1_790_000_000)
  assert.deepEqual(Object.keys(fresh).sort(), ['envelope', 'fingerprint', 'publicKey', 'sha256Fingerprint'])
  assert.equal(crypto.inspectMailAddressPublicKey(fresh.publicKey, 'carol@kutup.dev').fingerprint, fresh.fingerprint)
  // The generic account-envelope path refuses the mail-key purpose.
  assert.throws(() => crypto.openAccountRecord(fresh.envelope, mailVectors.masterKey, 23, mailVectors.binding), /typed export/)
  assert.throws(() => crypto.sealAccountRecord('AA==', mailVectors.masterKey, 23, 1, mailVectors.binding), /typed export/)

  // Mail between Kutup users (docs/plans/mail.md): a split message opens for
  // each recipient with the shared data packet; fresh ones round-trip.
  const splitVectors = JSON.parse(
    await readFile(`${root}/crates/kutup-crypto/tests/vectors/mail-split-v1.json`, 'utf8'),
  )
  const arrivalVectors = JSON.parse(
    await readFile(`${root}/crates/kutup-crypto/tests/vectors/mail-arrival-v1.json`, 'utf8'),
  )
  const b64bytes = (value) => new Uint8Array(Buffer.from(value, 'base64'))
  const joinPackets = (key, data) => new Uint8Array([...b64bytes(key), ...data])
  const aliceEnvelope = mailVectors.envelope
  const openAs = (message, sender) =>
    crypto.openMailMessage(masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint, message, sender)
  const splitData = b64bytes(splitVectors.dataPacket)
  const alicesCopy = openAs(joinPackets(splitVectors.keyPackets[0], splitData), mailVectors.publicKey)
  assert.deepEqual(Buffer.from(alicesCopy.data), Buffer.from(splitVectors.plaintext, 'base64'))
  assert.equal(alicesCopy.signed, true)
  assert.equal(alicesCopy.verified, true)
  assert.throws(() => openAs(joinPackets(splitVectors.keyPackets[1], splitData), mailVectors.publicKey))
  const arrived = openAs(b64bytes(arrivalVectors.ciphertext), undefined)
  assert.deepEqual(Buffer.from(arrived.data), Buffer.from(arrivalVectors.plaintext, 'base64'))
  assert.equal(arrived.signed, false)
  assert.equal(arrived.verified, false)
  assert.throws(() =>
    crypto.openMailMessage(masterKeySet(mailVectors.masterKey), mailVectors.binding, 'bob@kutup.dev', aliceEnvelope, mailVectors.fingerprint, b64bytes(arrivalVectors.ciphertext)),
  )
  const sealedMail = crypto.encryptMailMessage(
    masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint,
    [mailVectors.publicKey, splitVectors.bobPublicKey], new TextEncoder().encode('hello bob'),
  )
  assert.equal(sealedMail.keyPackets.length, 2)
  const reopenedMail = openAs(joinPackets(sealedMail.keyPackets[0], sealedMail.dataPacket), mailVectors.publicKey)
  assert.equal(new TextDecoder().decode(reopenedMail.data), 'hello bob')
  assert.equal(reopenedMail.verified, true)

  // End-to-end forwarding (docs/plans/mail-forwarding.md): the forwarder's
  // client makes the material with its key kept in WASM; the forwardee's
  // accepts only the activation made for this forwarding, signed by the
  // forwarder's key, and gets back a sealed key.
  const forwardee = crypto.generateMailAddressKey(masterKeySet(mailVectors.masterKey), mailVectors.binding, 'carol@kutup.dev', 1_790_000_000)
  const forwardingId = '6f1c2a3b-4d5e-4f60-8a71-b2c3d4e5f607'
  const made = crypto.makeMailForwarding(
    masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint,
    'carol@kutup.dev', forwardee.publicKey, forwardingId, 1_790_000_100, 1_790_604_900,
  )
  assert.deepEqual(Object.keys(made).sort(), ['activation', 'forwardeePublicKey', 'instances'])
  assert.equal(made.instances.length, 1)
  assert.equal(Buffer.from(made.instances[0].proxyParameter, 'base64').length, 32)
  const acceptAs = (id, forwarderKey, now) => crypto.acceptMailForwarding(
    masterKeySet(mailVectors.masterKey), mailVectors.binding, 'carol@kutup.dev', forwardee.envelope, forwardee.fingerprint,
    mailVectors.address, forwarderKey, id, now, made.activation,
  )
  const accepted = acceptAs(forwardingId, mailVectors.publicKey, 1_790_000_200)
  assert.deepEqual(Object.keys(accepted).sort(), ['fingerprint', 'privateKeyEnvelope', 'publicKey'])
  assert.equal(accepted.publicKey, made.forwardeePublicKey)
  assert.throws(() => acceptAs('0a1b2c3d-4e5f-4a6b-9c7d-8e9f0a1b2c3d', mailVectors.publicKey, 1_790_000_200))
  assert.throws(() => acceptAs(forwardingId, splitVectors.bobPublicKey, 1_790_000_200))
  assert.throws(() => acceptAs(forwardingId, mailVectors.publicKey, 1_790_604_901))

  // PGP with outside correspondents (docs/plans/mail.md, C3): Bob's key from
  // the split vectors stands in for an outside key.
  const bobKey = b64bytes(splitVectors.bobPublicKey)
  const outside = crypto.inspectExternalMailKey(bobKey, 'bob@kutup.dev')
  assert.equal(outside.publicKey, splitVectors.bobPublicKey)
  assert.match(outside.fingerprint, /^[0-9a-f]{40}$/)
  assert.throws(() => crypto.inspectExternalMailKey(bobKey, 'eve@kutup.dev'))
  assert.equal(crypto.describeExternalMailKey(bobKey).fingerprint, outside.fingerprint)
  // A key table's details (docs/plans/contact-keys.md): described, never refused.
  const details = crypto.describeExternalMailKeyDetails(bobKey, 'bob@kutup.dev')
  assert.equal(details.fingerprint, outside.fingerprint)
  assert.equal(details.state, 'usable')
  assert.equal(details.algorithm, 'ECC (Curve25519)')
  assert.equal(crypto.describeExternalMailKeyDetails(bobKey, 'eve@kutup.dev').state, 'otherAddress')
  // An address key leaves only locked with a passphrase, and comes back the same.
  const exportedKey = crypto.exportMailAddressKey(
    masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint, 'export passphrase',
  )
  assert.match(exportedKey, /^-----BEGIN PGP PRIVATE KEY BLOCK-----/)
  assert.throws(() => crypto.exportMailAddressKey(
    masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint, 'short',
  ))
  assert.throws(
    () => crypto.importMailAddressKey(masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, new TextEncoder().encode(exportedKey), 'wrong passphrase!'),
    (error) => error === 'wrong passphrase',
  )
  const reimported = crypto.importMailAddressKey(
    masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, new TextEncoder().encode(exportedKey), 'export passphrase',
  )
  assert.equal(reimported.fingerprint, mailVectors.fingerprint)
  // A shared mailbox's key: Alice gets a share sealed to her account key,
  // opens group mail with it, shares it with Bob's account key, and signs as
  // the group. A share opens only for its member, group and group key.
  const groupId = '5b0e7f3a-1d2c-4b8e-9f6a-7c3d2e1f0a9b'
  const aliceAccount = { server: 'kutup.dev', accountId: '3f1c9a52-6b7e-4f0e-9d1a-2c3b4d5e6f70' }
  const bobAccount = { server: 'kutup.dev', accountId: '8d2e4b61-0c3a-4e9f-b7d5-6a1f2e3c4d5b' }
  const aliceIdentity = crypto.deriveAccountIdentityKeys(mailVectors.masterKey)
  const bobIdentity = crypto.deriveAccountIdentityKeys(Buffer.alloc(32, 0x22).toString('base64'))
  const memberOf = (account, identity) => ({ account, incarnationId: identity.incarnationId, xwingPublicKey: identity.driveXwingPublicKey })
  const groupKey = crypto.generateMailGroupKey('hr@kutup.dev', groupId, 1_790_000_000, [memberOf(aliceAccount, aliceIdentity)])
  assert.equal(groupKey.shares.length, 1)
  const heldBy = (account, identity, share) => ({ account, hpkePrivateKey: identity.driveXwingPrivateKey, share, groupId, fingerprint: groupKey.fingerprint })
  const aliceHolds = heldBy(aliceAccount, aliceIdentity, groupKey.shares[0])
  const toGroup = crypto.encryptMailMessageAsGroup(aliceHolds, [groupKey.publicKey], new TextEncoder().encode('hr mail'))
  const groupMessage = new Uint8Array([...b64bytes(toGroup.keyPackets[0]), ...toGroup.dataPacket])
  const openedGroup = crypto.openMailGroupMessage(aliceHolds, groupMessage, groupKey.publicKey)
  assert.equal(new TextDecoder().decode(openedGroup.data), 'hr mail')
  assert.ok(openedGroup.signed && openedGroup.verified)
  const bobShares = crypto.reshareMailGroupKey(aliceHolds, [memberOf(bobAccount, bobIdentity)])
  assert.equal(bobShares.length, 1)
  const bobHolds = heldBy(bobAccount, bobIdentity, bobShares[0])
  assert.equal(new TextDecoder().decode(crypto.openMailGroupMessage(bobHolds, groupMessage).data), 'hr mail')
  // Bob's share is not Alice's, nor for another group.
  assert.throws(() => crypto.openMailGroupMessage({ ...bobHolds, account: aliceAccount }, groupMessage))
  assert.throws(() => crypto.openMailGroupMessage({ ...bobHolds, groupId: '00000000-0000-4000-8000-000000000000' }, groupMessage))
  assert.throws(() => crypto.openMailGroupMessage({ ...aliceHolds, share: bobShares[0] }, groupMessage))
  assert.match(crypto.encryptMailPgpAsGroup(aliceHolds, [groupKey.publicKey], new TextEncoder().encode('x')), /^-----BEGIN PGP MESSAGE-----/)

  // The shared mailbox's key lists: signed by its signing key, never the
  // server's. The checked-in chains verify or are refused as in Rust; a new
  // signer's seed stays in WASM and reaches owners and managers as shares.
  const chainVectors = JSON.parse(
    await readFile(`${root}/crates/kutup-crypto/tests/vectors/mail-group-chain-v1.json`, 'utf8'),
  )
  const verifyChain = (chain) => crypto.verifyMailGroupKeyChain(chainVectors.groupId, chain.firstSigner, chain.lists, chain.handovers)
  const validChain = verifyChain(chainVectors.valid)
  assert.equal(validChain.sequence, 3)
  assert.deepEqual(validChain.digests, chainVectors.validDigests)
  for (const refused of ['serverForged', 'oldSignerFork', 'missingHandover']) assert.throws(() => verifyChain(chainVectors[refused]), undefined, refused)
  assert.equal(verifyChain(chainVectors.adminRestart).sequence, 1)
  const groupFirstList = { address: 'hr@kutup.dev', sequence: 1, issuedAt: '2026-10-16T12:00:00Z', keys: [{ fingerprint: groupKey.fingerprint, sha256Fingerprint: groupKey.sha256Fingerprint, primary: true, flags: 3 }] }
  const firstSigner = crypto.newMailGroupSigner(groupId, [memberOf(aliceAccount, aliceIdentity)], groupFirstList, undefined, undefined)
  assert.equal(firstSigner.handover, undefined)
  const aliceSigns = { account: aliceAccount, hpkePrivateKey: aliceIdentity.driveXwingPrivateKey, groupId, signer: firstSigner.publicKey, signingShare: firstSigner.shares[0] }
  const groupSecondList = crypto.signMailGroupKeyList(aliceSigns, { ...groupFirstList, sequence: 2, previousHash: firstSigner.keyList.hash })
  const grown = crypto.verifyMailGroupKeyChain(groupId, firstSigner.publicKey, [firstSigner.keyList, groupSecondList], [])
  assert.equal(grown.sequence, 2)
  // Alice hands the lists over to a new signer Bob holds; Bob's share of the
  // first signer opens for him.
  const handedOver = crypto.newMailGroupSigner(groupId, [memberOf(bobAccount, bobIdentity)], { ...groupFirstList, sequence: 3, previousHash: groupSecondList.hash }, aliceSigns, groupSecondList.hash)
  const third = crypto.verifyMailGroupKeyChain(groupId, firstSigner.publicKey, [firstSigner.keyList, groupSecondList, handedOver.keyList], [handedOver.handover])
  assert.deepEqual(third.signers, [firstSigner.publicKey, handedOver.publicKey])
  const bobSignerShare = crypto.reshareMailGroupSigner(aliceSigns, [memberOf(bobAccount, bobIdentity)])[0]
  crypto.signMailGroupKeyList({ ...aliceSigns, account: bobAccount, hpkePrivateKey: bobIdentity.driveXwingPrivateKey, signingShare: bobSignerShare }, groupFirstList)
  assert.throws(() => crypto.signMailGroupKeyList({ ...aliceSigns, signingShare: bobSignerShare }, groupFirstList))
  const armoredPgp = crypto.encryptMailPgp(
    masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint,
    [splitVectors.bobPublicKey, mailVectors.publicKey], new TextEncoder().encode('pgp to bob'),
  )
  assert.match(armoredPgp, /^-----BEGIN PGP MESSAGE-----/)
  const ownPgp = openAs(new TextEncoder().encode(armoredPgp), mailVectors.publicKey)
  assert.equal(new TextDecoder().decode(ownPgp.data), 'pgp to bob')
  assert.equal(ownPgp.verified, true)
  assert.throws(() => crypto.verifyMailCleartext('not signed', undefined))
  // Encrypt and Sign per message (docs/plans/mail-encrypt-sign.md).
  const unsignedPgp = crypto.encryptMailPgpUnsigned([mailVectors.publicKey], new TextEncoder().encode('no signature'))
  const openedUnsigned = openAs(new TextEncoder().encode(unsignedPgp), mailVectors.publicKey)
  assert.equal(new TextDecoder().decode(openedUnsigned.data), 'no signature')
  assert.equal(openedUnsigned.signed, false)
  const unsignedSplit = crypto.encryptMailMessageUnsigned([mailVectors.publicKey], new TextEncoder().encode('split, unsigned'))
  assert.equal(unsignedSplit.keyPackets.length, 1)
  unsignedSplit.free()
  const signedPart = new TextEncoder().encode('Content-Type: text/plain\r\n\r\nsigned only\r\n')
  const detached = crypto.signMailDetached(masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint, signedPart)
  assert.match(detached, /^-----BEGIN PGP SIGNATURE-----/)
  assert.equal(crypto.verifyMailDetachedSignature(new TextEncoder().encode(detached), signedPart, mailVectors.publicKey), true)
  assert.equal(crypto.verifyMailDetachedSignature(new TextEncoder().encode(detached), new TextEncoder().encode('changed'), mailVectors.publicKey), false)
  // Inline PGP, signed only: a cleartext signature that verifies.
  const cleartext = crypto.signMailCleartext(masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, aliceEnvelope, mailVectors.fingerprint, 'İmzalı metin.\n')
  assert.match(cleartext, /^-----BEGIN PGP SIGNED MESSAGE-----/)
  const checkedCleartext = crypto.verifyMailCleartext(cleartext, mailVectors.publicKey)
  assert.equal(checkedCleartext.verified, true)
  assert.equal(checkedCleartext.text.trim(), 'İmzalı metin.')
  assert.equal(crypto.verifyMailCleartext(cleartext.replace('metin', 'yazı'), mailVectors.publicKey).verified, false)

}

// Contacts (docs/plans/contacts.md): bound to the account's key binding.
const contactVectors = JSON.parse(
  await readFile(`${root}/crates/kutup-crypto/tests/vectors/contact-card-v3.json`, 'utf8'),
)
const contactIdentity = crypto.deriveAccountIdentityKeys(contactVectors.masterKey)
// Signing a reordered summary gives the canonical bytes and the vector signature.
const reordered = JSON.parse(contactVectors.summary)
const shuffled = JSON.stringify({ pinnedKeys: reordered.pinnedKeys, groups: reordered.groups, emails: reordered.emails, name: reordered.name, uid: reordered.uid, v: reordered.v })
const signedContact = crypto.signContactSummary(contactVectors.masterKey, contactVectors.binding, contactVectors.revision, shuffled)
assert.equal(signedContact.summary, contactVectors.summary)
assert.equal(signedContact.signature, contactVectors.signature)
assert.equal(
  crypto.verifyContactSummary(contactVectors.summary, contactVectors.signature, contactVectors.binding, contactVectors.revision, contactIdentity.authorityPublicKey).name,
  'Ayşe Yılmaz',
)
assert.throws(() => crypto.verifyContactSummary(contactVectors.summary.replace('ayse@example.com', 'evil@example.com'), contactVectors.signature, contactVectors.binding, contactVectors.revision, contactIdentity.authorityPublicKey))
for (const refused of contactVectors.refusedSignatures) {
  assert.throws(() => crypto.verifyContactSummary(contactVectors.summary, refused.signature, refused.binding, contactVectors.revision, contactIdentity.authorityPublicKey), undefined, refused.case)
}
assert.throws(() => crypto.signContactSummary(contactVectors.masterKey, 'alice@kutup.dev', contactVectors.revision, shuffled))
// A newer client's field is kept, signed in its sorted place, and given back
// (docs/plans/format-evolution.md, rule 3).
const newerSummary = crypto.signContactSummary(contactVectors.masterKey, contactVectors.binding, contactVectors.revision, JSON.stringify({ ...reordered, birthday: '1990-01-01' }))
assert.ok(newerSummary.summary.startsWith('{"birthday":"1990-01-01",'))
assert.equal(
  crypto.verifyContactSummary(newerSummary.summary, newerSummary.signature, contactVectors.binding, contactVectors.revision, contactIdentity.authorityPublicKey).birthday,
  '1990-01-01',
)
assert.deepEqual(
  crypto.openContactCard(masterKeySet(contactVectors.masterKey), contactVectors.binding, contactVectors.uid, contactVectors.sealed),
  { value: contactVectors.vcard, revision: contactVectors.revision },
)
for (const refused of contactVectors.refusedCards) {
  assert.throws(() => crypto.openContactCard(masterKeySet(contactVectors.masterKey), refused.binding, refused.uid, refused.sealed), undefined, refused.case)
}
const resealedCard = crypto.sealContactCard(masterKeySet(contactVectors.masterKey), contactVectors.binding, contactVectors.uid, contactVectors.revision + 1, contactVectors.vcard)
assert.deepEqual(crypto.openContactCard(masterKeySet(contactVectors.masterKey), contactVectors.binding, contactVectors.uid, resealedCard), { value: contactVectors.vcard, revision: contactVectors.revision + 1 })
assert.throws(() => crypto.sealContactCard(masterKeySet(contactVectors.masterKey), contactVectors.binding, contactVectors.uid, 0, contactVectors.vcard))
assert.throws(() => crypto.openContactCard(masterKeySet(contactVectors.masterKey), contactVectors.binding, 'another-uid', resealedCard))
assert.throws(() => crypto.sealContactCard(masterKeySet(contactVectors.masterKey), 'alice@kutup.dev', contactVectors.uid, 1, contactVectors.vcard))

// Sealed mail names (docs/plans/mail-filters.md): bound to the key binding.
const nameVectors = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/mail-names-v3.json`, 'utf8'))
assert.deepEqual(crypto.openMailName(masterKeySet(nameVectors.masterKey), nameVectors.binding, nameVectors.kind, nameVectors.id, nameVectors.sealed), { value: nameVectors.name, revision: nameVectors.revision })
for (const refused of nameVectors.refused) {
  assert.throws(() => crypto.openMailName(masterKeySet(nameVectors.masterKey), refused.binding, refused.kind, refused.id, refused.sealed), undefined, refused.case)
}
const resealedName = crypto.sealMailName(masterKeySet(nameVectors.masterKey), nameVectors.binding, 'label', nameVectors.id, 5, nameVectors.name)
assert.deepEqual(crypto.openMailName(masterKeySet(nameVectors.masterKey), nameVectors.binding, 'label', nameVectors.id, resealedName), { value: nameVectors.name, revision: 5 })
assert.throws(() => crypto.openMailName(masterKeySet(nameVectors.masterKey), nameVectors.binding, 'folder', nameVectors.id, resealedName))
assert.throws(() => crypto.openMailName(masterKeySet(nameVectors.masterKey), nameVectors.binding, 'label', '00000000-0000-4000-8000-000000000000', resealedName))
assert.throws(() => crypto.sealMailName(masterKeySet(nameVectors.masterKey), 'alice@kutup.dev', 'label', nameVectors.id, 5, nameVectors.name))

// Records-scope plaintexts (docs/plans/account-records.md, W3): a record id
// hashed under the object-id key, a record that opens only under its own id
// and scope, a newer client's fields kept, and a newer version refused as
// newer, never as corrupt.
{
  const keys = masterKeySet(nameVectors.masterKey)
  const objectIdKey = Buffer.alloc(32, 7).toString('base64')
  const groupId = crypto.scopeRecordId(objectIdKey, 'contactGroups', Buffer.alloc(16, 1).toString('base64'))
  assert.match(groupId, /^[A-Za-z0-9_-]{43}$/)
  assert.notEqual(crypto.scopeRecordId(objectIdKey, 'calendarSettings', Buffer.alloc(16, 1).toString('base64')), groupId)
  assert.throws(() => crypto.scopeRecordId(objectIdKey, 'pins', Buffer.alloc(16, 1).toString('base64')))
  const sealed = crypto.sealScopeRecord(keys, nameVectors.binding, 'contactGroups', groupId, 2, '{"v":1,"name":"Aile","color":"#8080ff","icon":"home"}')
  const opened = crypto.openScopeRecord(keys, nameVectors.binding, 'contactGroups', groupId, sealed)
  assert.equal(opened.revision, 2)
  assert.deepEqual(JSON.parse(opened.value), { v: 1, name: 'Aile', color: '#8080ff', icon: 'home' })
  assert.throws(() => crypto.openScopeRecord(keys, nameVectors.binding, 'calendarSettings', groupId, sealed))
  const otherId = crypto.scopeRecordId(objectIdKey, 'contactGroups', Buffer.alloc(16, 2).toString('base64'))
  assert.throws(() => crypto.openScopeRecord(keys, nameVectors.binding, 'contactGroups', otherId, sealed))
  assert.throws(() => crypto.sealScopeRecord(keys, nameVectors.binding, 'contactGroups', groupId, 1, '{"v":1,"name":"","color":"#8080ff"}'))
  assert.throws(
    () => crypto.sealScopeRecord(keys, nameVectors.binding, 'calendarSettings', groupId, 1, '{"v":2,"color":"#8080ff","display":true}'),
    /newer format/,
  )
  const settings = crypto.sealScopeRecord(keys, nameVectors.binding, 'calendarSettings', groupId, 1, '{"v":1,"color":"#1da583","display":false}')
  assert.deepEqual(JSON.parse(crypto.openScopeRecord(keys, nameVectors.binding, 'calendarSettings', groupId, settings).value), { v: 1, color: '#1da583', display: false })
}

// Drive identity (docs/plans/drive-identity-pins.md): the Drive key binding
// names the account, its server and id (a statement to others); the pin
// list, keyed by account id, binds the key binding.
const identityVectors = JSON.parse(
  await readFile(`${root}/crates/kutup-crypto/tests/vectors/identity-pins-v4.json`, 'utf8'),
)
const iv = identityVectors
const ivAccount = crypto.parseAccountRef(iv.account)
assert.equal(crypto.signDriveKeyBinding(iv.masterKey, ivAccount, 1), iv.driveKeyBinding)
assert.equal(crypto.verifyDriveKeyBinding(ivAccount, iv.authorityPublicKey, iv.driveXwingPublicKey, iv.driveSigningPublicKey, iv.driveKeyBinding, 1), true)
// The epoch is signed: the same binding at another epoch fails, and epochs start at 1.
assert.equal(crypto.verifyDriveKeyBinding(ivAccount, iv.authorityPublicKey, iv.driveXwingPublicKey, iv.driveSigningPublicKey, iv.driveKeyBinding, 2), false)
assert.throws(() => crypto.signDriveKeyBinding(iv.masterKey, ivAccount, 0), /epoch/)
// Another account, a swapped recipient key or signer, another authority: refused.
assert.equal(crypto.verifyDriveKeyBinding({ ...ivAccount, accountId: '00000000-0000-4000-8000-000000000000' }, iv.authorityPublicKey, iv.driveXwingPublicKey, iv.driveSigningPublicKey, iv.driveKeyBinding, 1), false)
assert.equal(crypto.verifyDriveKeyBinding(ivAccount, iv.authorityPublicKey, iv.driveSigningPublicKey, iv.driveSigningPublicKey, iv.driveKeyBinding, 1), false)
assert.equal(crypto.verifyDriveKeyBinding(ivAccount, iv.driveSigningPublicKey, iv.driveXwingPublicKey, iv.driveSigningPublicKey, iv.driveKeyBinding, 1), false)
assert.equal(crypto.verifyDriveKeyBinding(ivAccount, iv.authorityPublicKey, iv.driveXwingPublicKey, iv.driveSigningPublicKey, 'not base64', 1), false)
// An address in place of an account is refused outright.
assert.throws(() => crypto.signDriveKeyBinding(iv.masterKey, 'alice@kutup.dev', 1))
assert.deepEqual(crypto.openIdentityPins(masterKeySet(iv.masterKey), iv.binding, iv.sealed), { value: iv.pins, revision: iv.revision })
for (const refused of iv.refused) {
  assert.throws(() => crypto.openIdentityPins(masterKeySet(iv.masterKey), refused.binding, refused.sealed), undefined, refused.case)
}
const resealedPins = crypto.sealIdentityPins(masterKeySet(iv.masterKey), iv.binding, 8, iv.pins)
assert.deepEqual(crypto.openIdentityPins(masterKeySet(iv.masterKey), iv.binding, resealedPins), { value: iv.pins, revision: 8 })
assert.throws(() => crypto.sealIdentityPins(masterKeySet(iv.masterKey), iv.binding, 0, iv.pins))
assert.throws(() => crypto.sealIdentityPins(masterKeySet(iv.masterKey), iv.account, 8, iv.pins))
assert.equal(crypto.incarnationIdOfAuthority(iv.authorityPublicKey), crypto.deriveAccountIdentityKeys(iv.masterKey).incarnationId)

// What every app does with the list: the same rules as Rust (record, lookup,
// identityPinsAt, apply_rename), and the lists refused.
{
  const r = iv.rules
  const chain = JSON.stringify(r.chain)
  const since = '2026-10-13T12:00:00Z'
  const { pins, ...applied } = crypto.applyAccountRenameToPins(r.before, r.dave, chain, since)
  assert.equal(pins, r.after)
  assert.deepEqual(applied, r.applied)
  const again = crypto.applyAccountRenameToPins(r.after, r.dave, chain, since)
  assert.equal(again.changed, false)
  assert.equal(again.pins, r.after)
  assert.throws(() => crypto.applyAccountRenameToPins(r.after, r.dave, JSON.stringify(r.rollback), since))
  for (const lookup of r.lookups) {
    assert.deepEqual(
      crypto.lookupIdentityPin(r.after, lookup.account, lookup.address ?? undefined, lookup.published ?? undefined),
      lookup.result,
      lookup.case,
    )
  }
  const at = crypto.identityPinsAt(r.after, 'david@kutup.dev')
  assert.equal(at.length, 2)
  for (const record of r.records) {
    const out = crypto.recordIdentityPin(record.before, record.account, record.address ?? undefined, record.authority, record.update, record.since)
    assert.equal(out.pins, record.after, record.case)
    assert.deepEqual(out.result, record.result, record.case)
    assert.equal(out.changed, record.after !== record.before, record.case)
  }
  // Fields from a later version are kept through an update.
  const kept0 = JSON.parse(r.preserved).pins[0]
  const kept = crypto.recordIdentityPin(r.preserved, kept0.account, undefined, kept0.authorityPublicKey, 'verified', since)
  assert.equal(kept.changed, true)
  const keptList = JSON.parse(kept.pins)
  assert.equal(keptList.pins[0].colour, 'blue')
  assert.equal(keptList.pins[0].renames.signedBy, 'x')
  assert.equal(keptList.pins[0].addresses[0].via, 'chain')
  assert.deepEqual(keptList.laterList, { a: [1, 2] })
  for (const refused of r.refusedLists) {
    assert.throws(() => crypto.sealIdentityPins(masterKeySet(iv.masterKey), iv.binding, 9, refused.pins), undefined, refused.case)
    assert.throws(() => crypto.recordIdentityPin(refused.pins, r.dave, undefined, iv.authorityPublicKey, 'firstSeen', since), undefined, refused.case)
  }
  // Shared mailboxes: the same rules as Rust (lookup_group, record_group).
  for (const g of r.groups) {
    assert.deepEqual(crypto.lookupGroupPin(g.before, g.server, g.groupId, g.signers, g.digests), g.found, g.case)
    const out = crypto.recordGroupPin(g.before, g.server, g.groupId, g.signers, g.digests, g.update, g.since)
    assert.equal(out.pins, g.after, g.case)
    assert.equal(out.changed, g.after !== g.before, g.case)
  }
  assert.throws(() => crypto.lookupGroupPin(r.after, 'kutup.dev', r.groups[0].groupId, [], r.groups[0].digests))
  // An account reference, never an address, keys a pin.
  assert.throws(() => crypto.lookupIdentityPin(r.after, 'dave@kutup.dev', undefined, undefined))
}

// Kutup Pass vault secrets (docs/plans/pass.md, "Vault secrets").

// The safety number every app shows (kutup-crypto safety_number, V3): Signal's
// fingerprint over each account and its authority, so a rename keeps it and a
// reset, or another account, changes it.
{
  for (const [name, folded] of vectors.nameFold.names) {
    assert.equal(crypto.foldName(name), folded, name)
  }
  for (const valid of vectors.accountRef.valid) {
    assert.deepEqual(crypto.parseAccountRef(valid.string), { server: valid.server, accountId: valid.accountId })
    assert.equal(crypto.accountRefString(valid.server, valid.accountId), valid.string)
  }
  for (const bad of vectors.accountRef.invalid) {
    assert.throws(() => crypto.parseAccountRef(bad), bad)
  }
  const v = vectors.safetyNumber
  const local = crypto.parseAccountRef(v.localAccount)
  const peer = crypto.parseAccountRef(v.peerAccount)
  const mine = crypto.deriveSafetyNumber(local, v.localAuthority, peer, v.peerAuthority)
  const theirs = crypto.deriveSafetyNumber(peer, v.peerAuthority, local, v.localAuthority)
  assert.equal(mine.fingerprint, v.fingerprint)
  assert.equal(theirs.fingerprint, v.fingerprint)
  assert.equal(mine.qrPayload, v.localQrPayload)
  assert.equal(theirs.qrPayload, v.peerQrPayload)
  assert.equal(crypto.safetyQrMatches(local, v.localAuthority, peer, v.peerAuthority, v.peerQrPayload), true)
  assert.equal(crypto.safetyQrMatches(local, v.localAuthority, peer, v.peerAuthority, v.localQrPayload), false)
  assert.equal(crypto.deriveSafetyNumber(local, v.localAuthority, peer, v.resetAuthority).fingerprint, v.resetFingerprint)
  const other = crypto.parseAccountRef(v.otherAccount)
  assert.equal(crypto.deriveSafetyNumber(local, v.localAuthority, other, v.peerAuthority).fingerprint, v.otherAccountFingerprint)
  assert.throws(() => crypto.deriveSafetyNumber('alice@kutup.dev', v.localAuthority, peer, v.peerAuthority))
}

// Account renames (kutup-crypto account_rename): a chain signed by the
// authority, binding the account id; rollbacks, broken and foreign chains,
// and the chain looked up for another account id, are refused.
{
  const v = vectors.accountRename
  for (const statement of v.chain) {
    assert.deepEqual(
      JSON.parse(
        crypto.signAccountRename(v.masterKey, v.accountId, statement.sequence, statement.previous, statement.current, statement.issuedAtMs),
      ),
      statement,
    )
  }
  const view = crypto.verifyAccountRenameChain(v.authorityPublicKey, v.accountId, JSON.stringify(v.chain))
  assert.equal(view.first, v.first)
  assert.equal(view.current, v.current)
  assert.equal(view.accountId, v.accountId)
  assert.deepEqual(view.addresses, ['alice@kutup.dev', 'alicia@kutup.dev', 'ali@kutup.dev'])
  const shorter = crypto.verifyAccountRenameChain(v.authorityPublicKey, v.accountId, JSON.stringify(v.chain.slice(0, 1)))
  crypto.verifyAccountRenameChain(v.authorityPublicKey, v.accountId, JSON.stringify(v.chain), JSON.stringify(shorter.digests))
  assert.throws(() =>
    crypto.verifyAccountRenameChain(v.authorityPublicKey, v.accountId, JSON.stringify(v.chain.slice(0, 1)), JSON.stringify(view.digests)),
  )
  for (const bad of v.invalidChains) {
    assert.throws(() => crypto.verifyAccountRenameChain(v.authorityPublicKey, v.accountId, JSON.stringify(bad.chain)), bad.why)
  }
  assert.throws(() => crypto.verifyAccountRenameChain(v.otherAuthorityPublicKey, v.accountId, JSON.stringify(v.chain)))
  assert.throws(() => crypto.verifyAccountRenameChain(v.authorityPublicKey, v.otherAccountId, JSON.stringify(v.chain)))
}

// OPAQUE sign-in (kutup-crypto opaque, suite 1): the browser's client against
// the vectors' sealed setup and stored record gives the vectors' export key,
// which opens the master key envelope; what must fail, fails.
{
  const v = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/opaque-v1.json`, 'utf8'))
  const server = crypto.OpaqueServer.open(v.sealedSetup, v.setupKey, v.setupKeyId)
  assert.throws(() => crypto.OpaqueServer.open(v.sealedSetup, v.setupKey, v.setupKeyId + 1))
  const signIn = (record, password, keyBinding = v.keyBinding) => {
    const login = crypto.OpaqueLogin.start(password)
    const started = server.loginStart(record, login.request, keyBinding)
    const finalization = login.finish(started.response)
    crypto.OpaqueServer.loginFinish(started.state, finalization)
    return login
  }
  const login = signIn(v.storedRecord, v.password)
  assert.throws(() => login.openMasterKey(v.masterKeyEnvelope, '9e8d7c6b-5a49-4382-a716-05f4e3d2c1b0'))
  assert.equal(login.openMasterKey(v.masterKeyEnvelope, v.keyBinding), v.masterKey)
  // Opened once: the export key is gone.
  assert.throws(() => login.openMasterKey(v.masterKeyEnvelope, v.keyBinding), /not finished/)
  assert.throws(() => login.finish('AAAA'), /already finished/)
  assert.throws(() => signIn(v.storedRecord, 'wrong'), /authentication failed/)
  assert.throws(() => signIn(undefined, v.password, 'nobody'), /authentication failed/)
  // The password change: the new record, the new password, the new envelope only.
  const changed = signIn(v.newStoredRecord, v.newPassword)
  assert.equal(changed.openMasterKey(v.newMasterKeyEnvelope, v.keyBinding), v.masterKey)
  // The old export key does not open the new envelope.
  const old = signIn(v.storedRecord, v.password)
  assert.throws(() => old.openMasterKey(v.newMasterKeyEnvelope, v.keyBinding))
  old.close()
  assert.throws(() => old.openMasterKey(v.masterKeyEnvelope, v.keyBinding), /not finished/)
  assert.throws(() => signIn(v.newStoredRecord, v.password), /authentication failed/)
  // A registration made in the browser signs in, and its envelope opens.
  const registration = crypto.OpaqueRegistration.start('browser password')
  const record = crypto.OpaqueServer.record(registration.finish(server.registrationResponse(registration.request, v.keyBinding)))
  const envelope = registration.sealMasterKey(v.masterKey, 1, v.keyBinding)
  assert.throws(() => registration.sealMasterKey(v.masterKey, 1, v.keyBinding), /not finished/)
  assert.equal(signIn(record, 'browser password').openMasterKey(envelope, v.keyBinding), v.masterKey)
}

// The account manifest (kutup-chat-proto account_identity,
// docs/plans/format-evolution.md): capabilities, extensions and a device kind
// this build doesn't know verify and are kept; a newer version is *newer than
// me*, not corrupt; the same signing bytes as Rust (the pin's hash).
{
  const v = JSON.parse(await readFile(`${root}/crates/kutup-chat-proto/tests/vectors/account-manifest-v3.json`, 'utf8'))
  const isNewer = (error) => String(error).startsWith('newer format: ')
  for (const [name, c] of Object.entries(v)) {
    const account = `aci:${c.manifest.account.accountId}@${c.manifest.account.server}`
    const sender = new crypto.CollabSender(account, null)
    try {
      if (c.outcome === 'ok') {
        sender.takeHead(c.manifest, null, false)
        assert.equal(sender.pin().hash, c.manifestHash, name)
      } else {
        assert.throws(() => sender.takeHead(c.manifest, null, false), (error) => isNewer(error) === (c.outcome === 'newer'), name)
      }
    } finally {
      sender.free()
    }
  }
  assert.deepEqual(Array.from(crypto.deviceCapabilities('chat', true)), [1])
  assert.deepEqual(Array.from(crypto.deviceCapabilities('editor', false)), [2])
  assert.throws(() => crypto.deviceCapabilities('watch', false))
}

// The account head (kutup-crypto account_head, docs/plans/rollback-protection.md):
// the browser computes the same scope digests and heads, tells the same
// outcomes apart, and checks indexes only against a head it verified.
{
  const v = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/account-head-v1.json`, 'utf8'))
  const head = new crypto.AccountHeadKeys(masterKeySet(v.masterKey), v.objectIdKey, v.binding, v.incarnationId, 1, 1, 1, 1, 1)
  assert.equal(head.writer(v.device), v.writer)
  // The heads record root generations 1: roots of another generation (a
  // server serving an older or a newer one) are refused.
  for (const gens of [[2, 1, 1, 1, 1], [1, 2, 1, 1, 1], [1, 1, 2, 1, 1], [1, 1, 1, 2, 1], [1, 1, 1, 1, 2]]) {
    const other = new crypto.AccountHeadKeys(masterKeySet(v.masterKey), v.objectIdKey, v.binding, v.incarnationId, ...gens)
    assert.throws(() => other.check(undefined, v.sealed[0], undefined), /rootGenerationMismatch/)
  }
  for (const [i, index] of v.indexes.entries()) {
    assert.deepEqual(head.scope('contacts', JSON.stringify(index)), JSON.parse(v.heads[i]).scopes[0])
  }
  const named = (name) => ({ forked: v.forked, far: v.far, near: v.near })[name] ?? v.sealed[Number(name)]
  for (const check of v.checks) {
    const result = head.check(
      check.anchor === null || check.anchor === undefined ? undefined : JSON.stringify(v.anchors[check.anchor]),
      named(check.current),
      check.segment ? JSON.stringify(check.segment.map(named)) : undefined,
    )
    assert.deepEqual(result.status(), check.status, check.case)
    // Only a trusted head comes with a verified one.
    const verified = result.takeVerified()
    assert.equal(verified !== undefined, ['fresh', 'current', 'extends'].includes(check.status.kind), check.case)
    verified?.free()
    result.free()
  }
  // A verified head checks its index and refuses the others.
  const checked = head.check(undefined, v.sealed[2], undefined)
  const verified = checked.takeVerified()
  assert.equal(checked.takeVerified(), undefined, 'taken once')
  assert.deepEqual(verified.anchor(), v.anchors[2])
  assert.equal(head.checkIndex(verified, 'contacts', JSON.stringify(v.indexes[2])), 'matches')
  assert.equal(head.checkIndex(verified, 'mailNames', '[]'), 'uncovered')
  for (const refused of v.refusedIndexes) {
    assert.throws(() => head.checkIndex(verified, 'contacts', JSON.stringify(refused.index)), undefined, refused.case)
  }
  // A check elsewhere does not touch it: a head a write holds stays its own.
  const elsewhere = head.check(JSON.stringify(v.anchors[2]), v.sealed[0], undefined)
  assert.equal(elsewhere.status().kind, 'rollback')
  assert.equal(elsewhere.takeVerified(), undefined)
  assert.equal(head.checkIndex(verified, 'contacts', JSON.stringify(v.indexes[2])), 'matches')
  assert.throws(() => head.check(undefined, 'AAAA', undefined))
  // A head written here follows it, and is committed; a copy is independent.
  const copy = verified.copy()
  const next = head.next(verified, v.writer, JSON.stringify([head.scope('contacts', JSON.stringify(v.indexes[2]))]))
  const committed = head.committed(copy, next)
  assert.equal(committed.anchor().sequence, 4)
  assert.equal(verified.anchor().sequence, 3)
  assert.throws(() => head.committed(committed, next), undefined, 'a head follows only its own base')
  // A rollback re-anchors only when the person confirms; the record matches Rust's.
  assert.throws(() => head.reanchor(JSON.stringify(v.anchors[2]), v.sealed[0], undefined, false, v.reanchored.atMs))
  const reanchored = head.reanchor(JSON.stringify(v.anchors[2]), v.sealed[0], undefined, true, v.reanchored.atMs)
  assert.deepEqual(reanchored.record(), v.reanchored)
  const moved = reanchored.takeVerified()
  assert.deepEqual(moved.anchor(), v.reanchored.to)

  // What a device keeps: named per account and incarnation, sealed, opened
  // only for its incarnation, advanced only to a verified head.
  assert.equal(head.localStateName(), v.localName)
  assert.deepEqual(head.openLocalState(v.localSealed), v.localState)
  const other = new crypto.AccountHeadKeys(masterKeySet(v.masterKey), v.objectIdKey, v.binding, '6'.repeat(64), 1, 1, 1, 1, 1)
  assert.notEqual(other.localStateName(), v.localName)
  assert.throws(() => other.openLocalState(v.localSealed))
  assert.throws(() => other.sealLocalState(JSON.stringify(v.localState)), /another incarnation/)
  other.free()
  const fresh = head.newLocalState()
  assert.equal(fresh.anchor, null)
  assert.match(fresh.deviceId, /^[0-9a-f]{32}$/)
  const advanced = head.advanceLocalState(JSON.stringify(fresh), verified, 5)
  assert.equal(advanced.changed, true)
  assert.deepEqual(advanced.state.anchor, v.anchors[2])
  assert.equal(advanced.state.log[0].kind, 'startedFresh')
  assert.deepEqual(head.openLocalState(head.sealLocalState(JSON.stringify(advanced.state))), advanced.state)
  // A re-anchoring record is taken only with the head that re-anchoring gave.
  assert.throws(() => head.reanchoredLocalState(JSON.stringify(advanced.state), JSON.stringify(v.reanchored), verified), /not this re-anchoring/)
  const again = head.reanchoredLocalState(JSON.stringify(advanced.state), JSON.stringify(v.reanchored), moved)
  assert.deepEqual(again.anchor, v.reanchored.to)
  for (const handle of [checked, elsewhere, verified, copy, committed, reanchored, moved]) handle.free()
  head.free()
}

// Calendars (docs/plans/calendar.md, E1; docs/plans/wipe-unification.md, W4):
// the owner unlocks the calendar from its own share of the passphrase, with
// the keys its identity root derives, and the event and metadata (signed by
// the mail vectors' address key) open as the Rust vectors say; the refused
// ones don't.
if (build !== 'crypto-calendar') {
  for (const name of ['createCalendar', 'unlockCalendar', 'unlockSharedCalendar', 'rotateCalendar', 'createCalendarLink', 'openCalendarLink', 'calendarTimeZones', 'calendarOccurrences', 'calendarRuleText']) {
    assert.equal(crypto[name], undefined, `${name} is in the plain crypto build`)
  }
} else {
  const v = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/calendar-v1.json`, 'utf8'))
  const owner = [masterKeySet(mailVectors.masterKey), mailVectors.binding, mailVectors.address, mailVectors.envelope, mailVectors.fingerprint]
  const unlock = (id, generation, share, locked) => crypto.unlockCalendar(v.ownerIdentityRoot, v.ownerAccount, id, generation, share, locked)
  const unlocked = unlock(v.calendarId, v.keyGeneration, v.passphraseShare, v.calendarLockedSecretKey)
  const opened = unlocked.openEvent(v.event, [v.ownerPublicKey])
  assert.equal(opened.verified, true)
  assert.deepEqual(opened.fields, v.fields)
  const sealedMetadata = { keyPacket: v.metadata.keyPacket, dataPacket: v.metadata.dataPacket, signature: v.metadata.signature }
  const metadata = unlocked.openMetadata(sealedMetadata, v.calendarId, [v.ownerPublicKey])
  assert.deepEqual(metadata, { name: v.metadata.name, description: v.metadata.description, verified: true, rest: { v: 1 } })
  // Bound to its calendar: under another id, refused.
  assert.throws(() => unlocked.openMetadata(sealedMetadata, 'another-calendar', [v.ownerPublicKey]))
  assert.equal(unlocked.fingerprint, v.calendarFingerprint)
  // Nothing seals to a public key handed in: only the unlocked calendar seals.
  assert.equal(crypto.sealCalendarEvent, undefined)
  assert.equal(crypto.sealCalendarMetadata, undefined)
  for (const refused of v.refused) {
    let accepted = false
    try {
      accepted = unlocked.openEvent(refused.event, [v.ownerPublicKey]).verified
    } catch {
      accepted = false
    }
    assert.equal(accepted, false, refused.why)
  }
  // Another calendar's, another key generation's, another account's share:
  // the calendar doesn't unlock; nor under another id or generation.
  assert.ok(v.refusedShares.length > 0)
  for (const refused of v.refusedShares) {
    assert.throws(() => unlock(v.calendarId, v.keyGeneration, refused.share, v.calendarLockedSecretKey), undefined, refused.why)
  }
  assert.throws(() => unlock('7f1d3c2a-8b4e-4f7a-9c1d-2e3f4a5b6c7d', v.keyGeneration, v.passphraseShare, v.calendarLockedSecretKey))
  assert.throws(() => unlock(v.calendarId, v.keyGeneration + 1, v.passphraseShare, v.calendarLockedSecretKey))
  // What the browser seals, the vectors' calendar opens.
  const sealed = unlocked.sealEvent(...owner, v.fields)
  assert.deepEqual(unlocked.openEvent(sealed, [v.ownerPublicKey]).fields, v.fields)
  const renamed = unlocked.sealMetadata(...owner, v.calendarId, { name: 'Ev', description: '' })
  assert.equal(unlocked.openMetadata(renamed, v.calendarId, [v.ownerPublicKey]).name, 'Ev')
  // A rename keeps what a newer client wrote (docs/plans/format-evolution.md).
  const kept = unlocked.sealMetadata(...owner, v.calendarId, { name: 'Ev', description: '', rest: { v: 1, colourHint: 'teal' } })
  assert.deepEqual(unlocked.openMetadata(kept, v.calendarId, [v.ownerPublicKey]).rest, { v: 1, colourHint: 'teal' })
  // A new calendar, under the id the client drew, shared with the owner itself.
  const fresh = '8f1d3c2a-8b4e-4f7a-9c1d-2e3f4a5b6c7d'
  const made = crypto.createCalendar(...owner, v.ownerIdentityRoot, v.ownerAccount, fresh, { name: 'İş', description: '' }, 1790000000)
  const opened2 = unlock(fresh, 1, made.passphraseShare, made.lockedSecretKey)
  assert.equal(opened2.openMetadata(made.metadata, fresh, [v.ownerPublicKey]).name, 'İş')
  assert.equal(opened2.fingerprint, made.fingerprint)
  opened2.free()
  // Time zones: the bundled database, as the server converts.
  assert.equal(crypto.calendarLocalToUtc('2026-10-29T09:30:00', 'Europe/Istanbul'), v.startUtc)
  assert.equal(crypto.calendarUtcToLocal(v.startUtc, 'Europe/Istanbul'), '2026-10-29T09:30:00')
  assert.ok(crypto.calendarTimeZones().includes('Europe/Istanbul'))
  assert.throws(() => crypto.calendarLocalToUtc('2026-10-29T09:30:00', 'Nowhere/Else'))
  // Which generation opens an event: the key its key packets name.
  assert.equal(crypto.calendarEventKeyId(v.event), unlocked.keyId)
  // Invitations (docs/plans/calendar-e4.md §3, §6): the vectors' event,
  // attendee part, tokens, invitee key packet and answer open as Rust
  // wrote them; what the browser seals opens alike, and an attendee's
  // adopted copy opens with each part's own author.
  {
    const iv = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/calendar-invitation-v1.json`, 'utf8'))
    const ownerKey = { masterKeys: masterKeySet(mailVectors.masterKey), binding: mailVectors.binding, address: mailVectors.address, envelope: mailVectors.envelope, fingerprint: mailVectors.fingerprint }
    const withAttendees = unlocked.openEventWith(iv.event, iv.attendees, [v.ownerPublicKey], [v.ownerPublicKey])
    assert.equal(withAttendees.verified, true)
    assert.equal(withAttendees.attendeesVerified, true)
    assert.deepEqual(withAttendees.attendees.map((a) => a.email), ['bea@kutup.dev', 'guest@outside.example'])
    assert.deepEqual(withAttendees.tokens, iv.tokens)
    const rows = iv.tokens.map((t, i) => ({ token: t.token, answer: i === 0 ? iv.answer : null }))
    const answers = unlocked.openAnswers(iv.event, iv.sharedEventId, rows, [v.ownerPublicKey])
    assert.deepEqual(answers[0].answer, iv.answerJson)
    assert.equal(answers[0].verified, true)
    assert.equal(answers[1].answer, null)
    // Moved to another row or event, it opens as nothing.
    assert.equal(unlocked.openAnswers(iv.event, iv.sharedEventId, [{ token: iv.tokens[1].token, answer: iv.answer }], [v.ownerPublicKey])[0].answer, null)
    assert.equal(unlocked.openAnswers(iv.event, 'another', rows, [v.ownerPublicKey])[0].answer, null)
    // The invitee's key packet, opened with the address key.
    const shared = { sharedSigned: iv.event.sharedSigned, sharedEncrypted: iv.event.sharedEncrypted, attendees: iv.attendees }
    const invited = crypto.openInvitation(ownerKey, iv.inviteeKeyPacket, shared, [v.ownerPublicKey])
    assert.equal(invited.view.verified, true)
    assert.deepEqual(invited.view.tokens, iv.tokens)
    assert.equal(invited.tokenFor('BEA@kutup.dev'), iv.tokens[0].token)
    const mine = invited.sealAnswer(ownerKey, iv.sharedEventId, 'bea@kutup.dev', 'accepted', null, '2026-11-24T11:00:00Z')
    assert.equal(mine.token, iv.tokens[0].token)
    assert.equal(unlocked.openAnswers(iv.event, iv.sharedEventId, [mine], [v.ownerPublicKey])[0].answer.partstat, 'accepted')
    // An adopted copy: the shared parts the organizer's, the calendar parts the attendee's.
    const row = invited.adopt(unlocked, ownerKey, { dtstamp: '2026-11-24T11:00:00Z', transp: 'transparent' })
    const copy = { sharedKeyPacket: row.sharedKeyPacket, calendarKeyPacket: row.calendarKeyPacket, sharedSigned: iv.event.sharedSigned, sharedEncrypted: iv.event.sharedEncrypted, calendarSigned: row.calendarSigned, calendarEncrypted: row.calendarEncrypted }
    const openedCopy = unlocked.openEventWith(copy, iv.attendees, [v.ownerPublicKey], [v.ownerPublicKey])
    assert.equal(openedCopy.verified, true)
    assert.equal(openedCopy.fields.transp, 'transparent')
    assert.equal(unlocked.openEventWith(copy, null, [v.ownerPublicKey], []).verified, false)
    invited.free()
    // What the browser seals: a new invitation, then a change under the same shared key.
    const fields = { ...iv.fields, uid: 'browser-invite@kutup.dev' }
    const people = [{ email: 'Bea@Kutup.dev', name: 'Bea', optional: false }]
    const first = unlocked.sealInvitation(ownerKey, fields, people, [{ address: 'bea@kutup.dev', publicKey: v.ownerPublicKey }], null)
    assert.equal(first.tokens[0].email, 'bea@kutup.dev')
    assert.equal(first.invitees[0].address, 'bea@kutup.dev')
    const again = unlocked.sealInvitation(ownerKey, { ...fields, summary: 'changed' }, people, [], first.event)
    assert.deepEqual(again.tokens, first.tokens)
    assert.equal(unlocked.openEventWith(again.event, again.attendees, [v.ownerPublicKey], [v.ownerPublicKey]).fields.summary, 'changed')
    const plain = unlocked.sealInvitation(ownerKey, { ...fields, organizer: null }, [], [], null)
    assert.equal(plain.attendees, null)
  }

  unlocked.free()

  // Sharing (E3a, docs/plans/calendar-e3.md): a member opens the owner's
  // share of generation 2; refused shares don't open; a link opens the same
  // key from its URL secret; the browser's rotations and links open alike.
  const s = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/calendar-sharing-v1.json`, 'utf8'))
  const sharer = { account: s.ownerAccount, incarnationId: s.ownerIncarnationId, signingPublicKey: s.ownerSigningPublicKey }
  const member = { account: s.memberAccount, incarnationId: s.memberIncarnationId, xwingPublicKey: s.memberXwingPublicKey }
  const asMember = (share, generation = s.keyGeneration, id = s.calendarId) =>
    crypto.unlockSharedCalendar(s.memberIdentityRoot, s.memberAccount, sharer, id, generation, share, s.calendarLockedSecretKey)
  const shared = asMember(s.memberShare)
  assert.equal(shared.fingerprint, s.calendarFingerprint)
  assert.equal(shared.keyId, s.calendarKeyId)
  // A link's purpose: opens under its calendar and link, signed by the
  // owner's address key; what the browser seals opens alike.
  assert.deepEqual(shared.openLinkPurpose(s.linkPurpose, s.calendarId, s.linkId, [s.ownerAddressPublicKey]), { purpose: s.linkPurposeText, verified: true })
  assert.throws(() => shared.openLinkPurpose(s.linkPurpose, s.calendarId, '2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e', [s.ownerAddressPublicKey]))
  const purpose = shared.sealLinkPurpose(...owner, s.calendarId, s.linkId, 'Ev')
  assert.deepEqual(shared.openLinkPurpose(purpose, s.calendarId, s.linkId, [v.ownerPublicKey]), { purpose: 'Ev', verified: true })
  assert.throws(() => shared.sealLinkPurpose(...owner, s.calendarId, s.linkId, ' '))
  shared.free()
  for (const refused of s.refusedMemberShares) {
    assert.throws(() => asMember(refused.sealed), undefined, refused.why)
  }
  assert.throws(() => asMember(s.memberShare, s.keyGeneration - 1))
  // A member's share isn't the owner's own, nor the other way round.
  assert.throws(() => crypto.unlockCalendar(s.ownerIdentityRoot, s.ownerAccount, s.calendarId, s.keyGeneration, s.memberShare, s.calendarLockedSecretKey))
  assert.throws(() => asMember(s.ownShare))
  // The owner shares again: a new share the member opens.
  const again = crypto.shareCalendarPassphrase(s.ownerIdentityRoot, s.ownerAccount, s.calendarId, s.keyGeneration, s.ownShare, member)
  asMember(again).free()

  // Links: the URL secret opens the generation's key; anything else doesn't.
  const viaLink = (secret, sealed, generation = s.keyGeneration, link = s.linkId) =>
    crypto.openCalendarLink(secret, s.calendarId, link, generation, sealed, s.calendarLockedSecretKey)
  const viewer = viaLink(s.linkUrlSecret, s.linkPassphrase)
  assert.equal(viewer.fingerprint, s.calendarFingerprint)
  viewer.free()
  for (const refused of s.refusedLinkPassphrases) {
    assert.throws(() => viaLink(s.linkUrlSecret, refused.sealed), undefined, refused.why)
  }
  assert.throws(() => viaLink(s.linkUrlSecret, s.linkPassphrase, s.keyGeneration + 1))
  assert.throws(() => viaLink(Buffer.alloc(32, 1).toString('base64url'), s.linkPassphrase))
  // The secret is the owner's alone: its own account key opens it, the
  // member's (who holds the passphrase) doesn't.
  assert.equal(crypto.calendarLinkUrlSecret(s.ownerIdentityRoot, s.ownerAccount, s.linkId, s.linkOwnerSecret), s.linkUrlSecret)
  assert.throws(() => crypto.calendarLinkUrlSecret(s.memberIdentityRoot, s.memberAccount, s.linkId, s.linkOwnerSecret))
  // The access proof is exact.
  assert.equal(crypto.calendarLinkAccessProof(s.linkUrlSecret, s.linkId), s.linkAccessProof)
  // A new link from the owner's share of each live generation.
  const link2 = '3c4d5e6f-7a8b-4c9d-8e0f-1a2b3c4d5e6f'
  const made2 = crypto.createCalendarLink(s.ownerIdentityRoot, s.ownerAccount, s.calendarId, link2, [{ keyGeneration: s.keyGeneration, share: s.ownShare }])
  assert.equal(crypto.calendarLinkUrlSecret(s.ownerIdentityRoot, s.ownerAccount, link2, made2.secret), made2.urlSecret)
  assert.equal(made2.accessProof, crypto.calendarLinkAccessProof(made2.urlSecret, link2))
  assert.deepEqual(made2.passphrases.map((p) => p.keyGeneration), [s.keyGeneration])
  viaLink(made2.urlSecret, made2.passphrases[0].sealed, s.keyGeneration, link2).free()
  assert.throws(() => crypto.createCalendarLink(s.ownerIdentityRoot, s.ownerAccount, s.calendarId, link2, []))

  // A rotation: generation 3, the member's share and the link carried over;
  // the old generation's link copy stays as it was, for older events.
  const rotated = crypto.rotateCalendar(...owner, s.ownerIdentityRoot, s.ownerAccount, s.calendarId, s.keyGeneration, s.ownShare, {
    members: [member],
    names: { name: 'Ekip', description: '' },
    links: [{ linkId: s.linkId, secret: s.linkOwnerSecret }],
  }, 1790000000)
  assert.equal(rotated.keyGeneration, s.keyGeneration + 1)
  assert.notEqual(rotated.fingerprint, s.calendarFingerprint)
  const next = crypto.unlockSharedCalendar(s.memberIdentityRoot, s.memberAccount, sharer, s.calendarId, rotated.keyGeneration, rotated.memberShares[0].share, rotated.lockedSecretKey)
  assert.equal(next.fingerprint, rotated.fingerprint)
  assert.equal(next.openMetadata(rotated.metadata, s.calendarId, [v.ownerPublicKey]).name, 'Ekip')
  next.free()
  assert.equal(rotated.memberShares[0].account, s.memberAccount)
  const own3 = crypto.unlockCalendar(s.ownerIdentityRoot, s.ownerAccount, s.calendarId, rotated.keyGeneration, rotated.ownShare, rotated.lockedSecretKey)
  own3.free()
  const linked3 = crypto.openCalendarLink(s.linkUrlSecret, s.calendarId, s.linkId, rotated.keyGeneration, rotated.links[0].passphrase, rotated.lockedSecretKey)
  assert.equal(linked3.fingerprint, rotated.fingerprint)
  linked3.free()
  assert.equal(rotated.links[0].secret, undefined)
  // Compaction: a key packet the older generation opens, sealed again to
  // the newer one, names it and opens with it only.
  const older2 = crypto.unlockCalendar(s.ownerIdentityRoot, s.ownerAccount, s.calendarId, s.keyGeneration, s.ownShare, s.calendarLockedSecretKey)
  const newer3 = crypto.unlockCalendar(s.ownerIdentityRoot, s.ownerAccount, s.calendarId, rotated.keyGeneration, rotated.ownShare, rotated.lockedSecretKey)
  const purposePacket = s.linkPurpose.keyPacket
  assert.equal(crypto.calendarKeyPacketKeyId(purposePacket), older2.keyId)
  const movedPacket = newer3.rewrapKeyPacket(older2, purposePacket)
  assert.equal(crypto.calendarKeyPacketKeyId(movedPacket), newer3.keyId)
  assert.throws(() => older2.rewrapKeyPacket(newer3, purposePacket))
  older2.free()
  newer3.free()

  // Recurrence (E2): every vector case expands in the browser as in Rust and
  // as python-dateutil does.
  const recurrence = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/calendar-recurrence-v1.json`, 'utf8'))
  for (const c of recurrence.cases) {
    const start = 'date' in c.start ? { date: c.start.date } : c.start.zoned.tzid === 'UTC' ? { utc: `${c.start.zoned.local}Z` } : c.start
    const rule = crypto.calendarReadRule(c.rule)
    const text = crypto.calendarRuleText(rule)
    assert.deepEqual(crypto.calendarReadRule(text), rule, c.name)
    const exdate = (value) => ('date' in start ? { date: value } : 'utc' in start ? { utc: `${value}Z` } : { zoned: { local: value, tzid: start.zoned.tzid } })
    const fields = {
      uid: 'r@kutup.test', dtstamp: '2026-10-22T08:00:00Z', created: null, start, end: null, recurrenceId: null,
      rrule: text, exdates: (c.exdates ?? []).map(exdate), organizer: null, summary: null, description: null, location: null, status: null, transp: null, comment: null,
    }
    if (c.refused) {
      assert.throws(() => crypto.calendarOccurrences(fields, '1970-01-01T00:00:00Z', '2038-01-01T00:00:00Z', 10), c.name)
      continue
    }
    const occurrences = crypto.calendarOccurrences(fields, '1970-01-01T00:00:00Z', '2038-01-01T00:00:00Z', c.take)
    const local = occurrences.map((o) => o.start.date ?? o.start.zoned?.local ?? o.start.utc.replace('Z', '').replace(/\.\d+$/, ''))
    assert.deepEqual(local, c.local, c.name)
    if (c.utc?.length) assert.deepEqual(occurrences.map((o) => o.startUtc), c.utc, c.name)
  }
  // Outside Proton's subset: refused.
  assert.throws(() => crypto.calendarReadRule('FREQ=HOURLY'))
  assert.throws(() => crypto.calendarRuleText({ frequency: 'monthly', byDay: ['MO'] }))
  assert.deepEqual(crypto.calendarSupportedUntil({ zoned: { local: '2026-12-28T22:30:00', tzid: 'Europe/Istanbul' } }, '2026-12-29'), { utc: '2026-12-29T20:59:59Z' })
}

/** Another digest than `digest` (its first byte flipped), in canonical base64. */
const c0Digest = (digest) => {
  const raw = Buffer.from(digest, 'base64')
  raw[0] ^= 1
  return raw.toString('base64')
}

// The block format (docs/plans/drive-block-format.md): what WASM seals block
// by block is the Rust vectors' bytes (the nonces are synthetic), the vectors'
// own manifests open, and every block opens only at its own index. The
// manifest nonce is random, so a WASM manifest is checked by opening it. A
// reader opens only the manifest its metadata or descriptor commits to.
{
  const v = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/blocks-v1.json`, 'utf8'))
  const b64 = (bytes) => Buffer.from(bytes).toString('base64')
  const bytes = (text) => new Uint8Array(Buffer.from(text, 'base64'))
  const pattern = (start, length) => Uint8Array.from({ length }, (_, i) => ((start + i) * 31) % 251)
  const uuid = (raw) => Buffer.from(raw).toString('hex').replace(/^(.{8})(.{4})(.{4})(.{4})/, '$1-$2-$3-$4-')
  const drive = ['11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', 4]
  const attachment = '66666666-6666-4666-8666-666666666666'
  for (const c of v.cases.filter((c) => !c.name.startsWith('chat-backup'))) {
    const isDrive = c.name.startsWith('drive')
    const family = isDrive ? 'drive' : 'chatMedia'
    const encryptor = isDrive
      ? crypto.driveBlockEncryptor(v.key, ...drive, c.size)
      : crypto.chatMediaBlockEncryptor(v.key, attachment, c.size)
    assert.equal(b64(encryptor.header()), c.header, c.name)
    assert.equal(encryptor.objectLength, c.objectLen, c.name)
    const sealed = []
    for (let i = 0; i < encryptor.blockCount; i++) {
      const block = encryptor.sealNext(pattern(i * 4 * 1024 * 1024, encryptor.blockLength(i)))
      assert.equal(b64(block.subarray(0, 64)), c.blockHeads[i], `${c.name} block ${i}`)
      sealed.push(block)
    }
    if (c.lastBlock) assert.equal(b64(sealed.at(-1)), c.lastBlock, c.name)
    assert.equal(encryptor.manifestSha256, undefined)
    const tail = isDrive ? encryptor.finishSigned(identityMaster, '0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90', crypto.deriveAccountIdentityKeys(identityMaster).incarnationId) : encryptor.finish()
    const wasmDigest = encryptor.manifestSha256
    assert.throws(() => encryptor.sealNext(new Uint8Array(0)), /already finished/)
    encryptor.free()
    const open = (digest, manifest, header = bytes(c.header), revision = drive[1], id = attachment) => isDrive
      ? crypto.driveBlockReader(v.key, drive[0], drive[2], revision, digest, c.size, header, manifest)
      : crypto.chatMediaBlockReader(v.key, id, digest, header, manifest)

    // The vector's manifest, then the one WASM sealed.
    const layout = crypto.blockLayout(family)
    const vectorTail = bytes(c.tail)
    for (const manifestTail of [vectorTail, tail]) {
      const length = crypto.blockTrailerManifestLength(family, manifestTail.subarray(manifestTail.length - layout.trailerBytes))
      assert.equal(length, manifestTail.length - layout.trailerBytes)
      const manifest = manifestTail.subarray(0, length)
      const digest = manifestTail === vectorTail ? c.manifestDigest : wasmDigest
      // Not the committed manifest (the other one has another nonce): refused.
      assert.throws(() => open(manifestTail === vectorTail ? wasmDigest : c.manifestDigest, manifest))
      if (isDrive) assert.throws(() => crypto.driveBlockReader(v.key, drive[0], drive[2], drive[1], digest, c.size + 1, bytes(c.header), manifest))
      const reader = open(digest, manifest)
      assert.equal(reader.size, c.size)
      assert.equal(reader.objectLength, c.objectLen)
      for (let i = 0; i < sealed.length; i++) {
        assert.equal(reader.sealedBlockLength(i), sealed[i].length)
        assert.deepEqual(reader.openBlock(i, sealed[i]), pattern(i * 4 * 1024 * 1024, sealed[i].length - layout.blockOverhead))
      }
      if (sealed.length > 1) assert.throws(() => reader.openBlock(1, sealed[0]))
      const flipped = sealed[0].slice()
      flipped[30] ^= 1
      assert.throws(() => reader.openBlock(0, flipped))
      if (isDrive && manifestTail === vectorTail) {
        assert.equal(reader.signerAccountId, uuid(bytes(v.accountId)))
        assert.equal(reader.signerIncarnationId, v.incarnationId)
        reader.verifySigner(v.signerPublicKey)
        assert.throws(() => reader.verifySigner(crypto.deriveAccountIdentityKeys(identityMaster).driveSigningPublicKey))
      } else if (isDrive) {
        assert.equal(reader.signerAccountId, '0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90')
        assert.equal(reader.signerIncarnationId, crypto.deriveAccountIdentityKeys(identityMaster).incarnationId)
        reader.verifySigner(crypto.deriveAccountIdentityKeys(identityMaster).driveSigningPublicKey)
      } else {
        assert.equal(reader.signerAccountId, undefined)
        assert.equal(reader.signerIncarnationId, undefined)
      }
      reader.free()
    }
    // Another revision's or attachment's header: refused before any block.
    const otherTail = vectorTail.subarray(0, vectorTail.length - layout.trailerBytes)
    assert.throws(() => open(c.manifestDigest, otherTail, bytes(c.header), '44444444-4444-4444-8444-444444444444', '77777777-7777-4777-8777-777777777777'))
  }
  assert.throws(() => crypto.blockLayout('photos'))
  assert.throws(() => crypto.driveBlockEncryptor(v.key, ...drive, 1.5))

  // Backup media: keyed from the backup root, padded, and given back without
  // the padding, block by block.
  const backupRoot = Buffer.alloc(32, 0x61).toString('base64')
  const account = 'ab'.repeat(32)
  const backup = '0b9f4c0e-6a51-4d2f-9a33-5e1f6c7d8e90'
  const source = pattern(0, 1000)
  const encryptor = crypto.chatBackupMediaBlockEncryptor(backupRoot, account, backup, 'attachment:1', source.length)
  const mediaId = encryptor.mediaId
  const padded = new Uint8Array(encryptor.size)
  padded.set(source)
  const blocks = []
  for (let i = 0, at = 0; i < encryptor.blockCount; i++) {
    const length = encryptor.blockLength(i)
    blocks.push(encryptor.sealNext(padded.subarray(at, at + length)))
    at += length
  }
  const header = encryptor.header()
  const tail = encryptor.finish()
  const digest = encryptor.manifestSha256
  encryptor.free()
  const length = crypto.blockTrailerManifestLength('chatBackupMedia', tail.subarray(tail.length - 12))
  const reader = crypto.chatBackupMediaBlockReader(backupRoot, account, backup, mediaId, digest, header, tail.subarray(0, length))
  assert.equal(reader.sourceBytes, source.length)
  const restored = Buffer.concat(blocks.map((block, i) => reader.openBlock(i, block)))
  assert.deepEqual(new Uint8Array(restored), source)
  reader.free()
  assert.throws(() => crypto.chatBackupMediaBlockReader(backupRoot, account, backup, 'cd'.repeat(32), digest, header, tail.subarray(0, length)))
  assert.throws(() => crypto.chatBackupMediaBlockReader(backupRoot, account, backup, mediaId, c0Digest(digest), header, tail.subarray(0, length)))
}

// Chat profiles (moved from chat-core, docs/plans/chat-crypto-move.md): the
// account opens and reseals its own, a peer opens it with the profile key.
{
  const v = JSON.parse(await readFile(`${root}/crates/kutup-crypto/tests/vectors/profile-v1.json`, 'utf8'))
  // As a page passes them: the master-key set (generation 1 alone).
  const master = Buffer.from(masterKeySet(v.masterKey), 'base64')
  const upload = v.upload.request
  const view = crypto.accountProfileOpen(master, upload, v.account, v.binding)
  assert.equal(view.displayName, v.upload.displayName)
  assert.equal(view.avatar, v.upload.avatar)
  assert.equal(view.avatarContentType, v.upload.avatarContentType)
  assert.equal(view.revision, String(v.upload.revision))
  const lookup = crypto.accountProfileKey(master, upload, v.account, v.binding)
  assert.equal(lookup.key, v.upload.profileKey)
  assert.deepEqual(crypto.profileLookup(lookup.key), lookup)
  assert.deepEqual(crypto.profileOpenPeer(v.account, upload, lookup.key), view)
  // A bare key is not a master-key set.
  assert.throws(() => crypto.accountProfileOpen(Buffer.from(v.masterKey, 'base64'), upload, v.account, v.binding))
  // Another account's name or another master key: refused.
  assert.throws(() => crypto.profileOpenPeer('aci:00000000-0000-4000-8000-000000000001@example.com', upload, lookup.key))
  assert.throws(() => crypto.accountProfileOpen(Buffer.from(masterKeySet(Buffer.alloc(32, 8).toString('base64')), 'base64'), upload, v.account, v.binding))

  // The next revision keeps the key and opens with the new contents.
  const next = crypto.accountProfileSeal(master, upload, { displayName: '  Ayşe ', about: 'Merhaba' }, v.account, v.binding)
  assert.equal(next.revision, upload.revision + 1)
  assert.equal(next.version, upload.version)
  const reopened = crypto.accountProfileOpen(master, next, v.account, v.binding)
  assert.equal(reopened.displayName, 'Ayşe')
  assert.equal(reopened.about, 'Merhaba')
  assert.equal(reopened.avatar, undefined)
  // A first profile, and contents that fail validation.
  const first = crypto.accountProfileSeal(master, null, { displayName: 'Ali' }, v.account, v.binding)
  assert.equal(first.revision, 1)
  assert.throws(() => crypto.accountProfileSeal(master, null, { displayName: '   ' }, v.account, v.binding))
  assert.throws(() => crypto.profileLookup('AA=='))
}

// `.ics` files are the calendar-ics runtime's (scripts/test-calendar-ics-wasm.mjs),
// in neither crypto runtime (docs/plans/calendar.md, E2c).
for (const name of ['calendarImportIcs', 'calendarExportIcs']) assert.equal(crypto[name], undefined, `${name} is in the ${build} build`)

console.log(`${build} WASM canonical vectors passed`)
