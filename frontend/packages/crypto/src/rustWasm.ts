// One loader for Kutup-owned browser cryptography. Feature adapters expose
// typed operations; this module owns only generated-module initialization.

import type { IdentityRoot, ObjectIdKey } from './accountRoots'
import type { MasterKeys, MasterKeysBytes } from './masterKeys'
import { freshUrl, retryLoad } from './retry'

// The runtime's path is its build (`crypto-wasm`; `crypto-mail-wasm` for
// Mail; `crypto-calendar-wasm` for the apps with calendars) and its content hash (the build passes it in,
// @kutup/config/vite), so a new build is a new URL and the files can be
// cached for good. Without it (tests) the files are looked for directly
// under /crypto-wasm/.
declare const __KUTUP_CRYPTO_WASM__: string | undefined
const BASE = typeof __KUTUP_CRYPTO_WASM__ === 'string' && /\/[0-9a-f]{16}$/.test(__KUTUP_CRYPTO_WASM__) ? `/${__KUTUP_CRYPTO_WASM__}` : '/crypto-wasm'
const MODULE_URL = `${BASE}/kutup_crypto_wasm.js`
const WASM_URL = `${BASE}/kutup_crypto_wasm_bg.wasm`

/** A shared mailbox's key as a member holds it, as WASM takes it. */
export interface GroupKeyHolder {
  account: { server: string; accountId: string }
  hpkePrivateKey: string
  share: string
  groupId: string
  fingerprint: string
}

/** A shared mailbox's signing key as an owner or manager holds it, as WASM takes it. */
export interface GroupSignerHolderJs {
  account: { server: string; accountId: string }
  hpkePrivateKey: string
  groupId: string
  signer: string
  signingShare: string
}

/** A verified shared-mailbox key-list chain. */
export interface GroupKeyChainViewJs {
  firstSigner: string
  signer: string
  signers: string[]
  sequence: number
  digests: string[]
  newest: unknown
}

/** A member a group key is shared with: their account and checked account key. */
export interface GroupKeyMember {
  account: { server: string; accountId: string }
  incarnationId: string
  xwingPublicKey: string
}

/** `kutup-crypto-wasm`'s `BlockEncryptor` (blocks.rs). */
export interface WasmBlockEncryptor {
  header(): Uint8Array
  readonly size: number
  readonly blockCount: number
  readonly nextIndex: number
  blockLength(index: number): number
  blockOffset(index: number): number
  readonly objectLength: number
  /** Set once finished: the sealed manifest's SHA-256, canonical base64. */
  readonly manifestSha256: string | undefined
  sealNext(plaintext: Uint8Array): Uint8Array
  /** The sealed manifest and trailer of an unsigned family (Chat media, backup media). */
  finish(): Uint8Array
  /** For backup media: the media id the backup root derived for the source. */
  readonly mediaId: string | undefined
  finishSigned(identityRootBase64: string, uploaderAccountId: string, uploaderIncarnationId: string): Uint8Array
  free(): void
}

/** `kutup-crypto-wasm`'s `BlockReader` (blocks.rs): one object, read by block in any order. */
export interface WasmBlockReader {
  readonly size: number
  readonly blockCount: number
  readonly objectLength: number
  readonly signerAccountId: string | undefined
  readonly signerIncarnationId: string | undefined
  /** For backup media: the source's length without its padding. */
  readonly sourceBytes: number | undefined
  blockOffset(index: number): number
  sealedBlockLength(index: number): number
  /** Block `index`'s plaintext; throws unless the sealed bytes hash to the manifest's entry and open at that index. */
  openBlock(index: number, block: Uint8Array): Uint8Array
  /** Throws unless this Drive signing public key (base64) made the manifest's signature. */
  verifySigner(driveSigningPublicKeyBase64: string): void
  free(): void
}

export interface CryptoWasmModule {
  accountProfileKey(masterKeys: MasterKeysBytes, current: unknown, account: string, binding: string): import('./profile').ProfileLookup
  profileLookup(key: string): import('./profile').ProfileLookup
  profileOpenPeer(peer: string, encrypted: unknown, key: string): import('./profile').AccountProfileView
  accountProfileOpen(masterKeys: MasterKeysBytes, current: unknown, account: string, binding: string): import('./profile').AccountProfileView
  accountProfileSeal(
    masterKeys: MasterKeysBytes,
    current: unknown | null,
    update: import('./profile').AccountProfileInput,
    account: string,
    binding: string,
  ): unknown
  default(input?: unknown): Promise<unknown>
  sealLocalState(
    plaintextBase64: string,
    keyBase64: string,
    purpose: number,
    profile: string,
  ): string
  openLocalState(
    envelopeBase64: string,
    keyBase64: string,
    purpose: number,
    profile: string,
  ): string
  deriveRecoveryAuthProof(recoveryEntropyBase64: string, binding: string): string
  /** `roots` null: a new account's, made now. */
  sealAccountRoots(masterKeys: MasterKeys, binding: string, roots: unknown): unknown
  openAccountRoots(masterKeys: MasterKeys, binding: string, envelopes: string[], authorityBase64: string): unknown
  deriveAccountIdentityKeys(identityRoot: IdentityRoot): {
    authorityPublicKey: string
    authorityKeyId: string
    incarnationId: string
    driveXwingPublicKey: string
    driveXwingPrivateKey: string
    driveSigningPublicKey: string
  }
  signDriveKeyBinding(identityRoot: IdentityRoot, account: { server: string; accountId: string }, bindingEpoch: number): string
  deriveSafetyNumber(
    local: { server: string; accountId: string },
    localAuthorityBase64: string,
    peer: { server: string; accountId: string },
    peerAuthorityBase64: string,
  ): { fingerprint: string; qrPayload: string }
  safetyQrMatches(
    local: { server: string; accountId: string },
    localAuthorityBase64: string,
    peer: { server: string; accountId: string },
    peerAuthorityBase64: string,
    scanned: string,
  ): boolean
  foldName(name: string): string
  /** `aci:<uuid>@<server>` → `{ server, accountId }`; throws for anything else. */
  parseAccountRef(value: string): { server: string; accountId: string }
  /** `{ server, accountId }` → `aci:<uuid>@<server>`, both checked. */
  accountRefString(server: string, accountId: string): string
  foldAddress(address: string): string | undefined
  signAccountRename(
    identityRoot: IdentityRoot,
    accountId: string,
    sequence: number,
    previous: string,
    current: string,
    issuedAtMs: number,
  ): string
  verifyAccountRenameChain(
    authorityPublicBase64: string,
    accountId: string,
    chainJson: string,
    knownDigestsJson?: string | null,
  ): {
    incarnationId: string
    accountId: string
    first: string
    current: string
    addresses: string[]
    sequence: number
    digests: string[]
  }
  recordIdentityPin(
    pinsJson: string,
    account: { server: string; accountId: string },
    address: string | undefined,
    authorityPublicBase64: string,
    update: string,
    since: string,
  ): unknown
  lookupIdentityPin(
    pinsJson: string,
    account: { server: string; accountId: string },
    address?: string,
    publishedAuthorityBase64?: string,
  ): unknown
  identityPinsAt(pinsJson: string, address: string): unknown
  lookupGroupPin(pinsJson: string, server: string, groupId: string, signers: string[], digests: string[]): unknown
  recordGroupPin(pinsJson: string, server: string, groupId: string, signers: string[], digests: string[], update: string, since: string): unknown
  applyAccountRenameToPins(pinsJson: string, account: { server: string; accountId: string }, chainJson: string, since: string): unknown
  verifyDriveKeyBinding(
    account: { server: string; accountId: string },
    authorityPublicKeyBase64: string,
    driveXwingPublicKeyBase64: string,
    driveSigningPublicKeyBase64: string,
    bindingBase64: string,
    bindingEpoch: number,
  ): boolean
  incarnationIdOfAuthority(authorityPublicKeyBase64: string): string
  sealIdentityPins(masterKeys: MasterKeys, binding: string, revision: number, pinsJson: string): string
  openIdentityPins(masterKeys: MasterKeys, binding: string, sealedBase64: string): { value: string; revision: number }
  signContactSummary(identityRoot: IdentityRoot, binding: string, revision: number, summaryJson: string): { summary: string; signature: string }
  verifyContactSummary(
    summary: string,
    signatureBase64: string,
    binding: string,
    revision: number,
    authorityPublicKeyBase64: string,
  ): import('./contactCard').ContactSummary
  sealContactCard(masterKeys: MasterKeys, binding: string, uid: string, revision: number, vcard: string): string
  openContactCard(masterKeys: MasterKeys, binding: string, uid: string, sealedBase64: string): { value: string; revision: number }
  sealMailName(masterKeys: MasterKeys, binding: string, kind: string, id: string, revision: number, name: string): string
  openMailName(masterKeys: MasterKeys, binding: string, kind: string, id: string, sealedBase64: string): { value: string; revision: number }
  inspectAccountRecord(envelopeBase64: string): { purpose: number; generation: number }
  scopeRecordId(objectIdKeyBase64: string, scope: string, plainIdBase64: string): string
  sealScopeRecord(masterKeys: MasterKeys, binding: string, scope: string, id: string, revision: number, json: string): string
  openScopeRecord(masterKeys: MasterKeys, binding: string, scope: string, id: string, sealedBase64: string): { value: string; revision: number }
  RevisionGuardKeys: new (masterKeys: MasterKeys, objectIdKeyBase64: string, binding: string) => import('./revisionGuard').GuardKeys & { free(): void }
  LocalChainPins: new (masterKeys: MasterKeys, objectIdKeyBase64: string, binding: string) => import('./localChainPins').ChainPinKeys & { free(): void }
  CollabSender: new (account: string, pin: unknown) => import('./accountManifest').CollabSenderHandle
  deliveredFrameSender(delivered: Uint8Array): string
  sealManifestPins(pins: unknown, masterKeys: MasterKeys, profile: string): string
  openManifestPins(envelopeBase64: string, masterKeys: MasterKeys, profile: string): unknown
  AccountHeadKeys: new (
    masterKeys: MasterKeys,
    objectIdKey: ObjectIdKey,
    binding: string,
    incarnationId: string,
    identityGeneration: number,
    driveGeneration: number,
    objectIdGeneration: number,
    pseudonymGeneration: number,
    callLinkGeneration: number,
  ) => AccountHeadKeysHandle
  OpaqueLogin: { start(password: string): OpaqueLoginHandle }
  OpaqueRegistration: { start(password: string): OpaqueRegistrationHandle }
  generateMailGroupKey(
    groupAddress: string,
    groupId: string,
    createdAtSecs: number,
    members: GroupKeyMember[],
  ): { publicKey: string; fingerprint: string; sha256Fingerprint: string; shares: string[] }
  reshareMailGroupKey(
    key: GroupKeyHolder,
    members: GroupKeyMember[],
  ): string[]
  openMailGroupMessage(
    key: GroupKeyHolder,
    message: Uint8Array,
    senderPublicKeyBase64?: string,
  ): { data: Uint8Array; signed: boolean; verified: boolean; free(): void }
  encryptMailMessageUnsigned(recipientPublicKeys: string[], plaintext: Uint8Array): { keyPackets: string[]; dataPacket: Uint8Array; free(): void }
  encryptMailPgpUnsigned(recipientPublicKeys: string[], plaintext: Uint8Array): string
  signMailDetached(masterKeys: MasterKeys, binding: string, address: string, envelopeBase64: string, fingerprintHex: string, content: Uint8Array): string
  signMailCleartext(masterKeys: MasterKeys, binding: string, address: string, envelopeBase64: string, fingerprintHex: string, text: string): string
  signMailCleartextAsGroup(
    key: GroupKeyHolder,
    text: string,
  ): string
  signMailDetachedAsGroup(
    key: GroupKeyHolder,
    content: Uint8Array,
  ): string
  encryptMailMessageAsGroup(
    key: GroupKeyHolder,
    recipientPublicKeys: string[],
    plaintext: Uint8Array,
  ): { keyPackets: string[]; dataPacket: Uint8Array; free(): void }
  encryptMailPgpAsGroup(
    key: GroupKeyHolder,
    recipientPublicKeys: string[],
    plaintext: Uint8Array,
  ): string
  exportMailAddressKey(
    masterKeys: MasterKeys,
    binding: string,
    address: string,
    envelopeBase64: string,
    fingerprintHex: string,
    passphrase: string,
  ): string
  importMailAddressKey(
    masterKeys: MasterKeys,
    binding: string,
    address: string,
    file: Uint8Array,
    passphrase: string,
  ): { publicKey: string; envelope: string; fingerprint: string; sha256Fingerprint: string }
  generateMailAddressKey(
    masterKeys: MasterKeys,
    binding: string,
    address: string,
    createdAtSecs: number,
  ): import('./mailKey').GeneratedMailAddressKey
  inspectMailAddressPublicKey(
    publicKeyBase64: string,
    address: string,
  ): { fingerprint: string; sha256Fingerprint: string; createdAt: number }
  armorMailPublicKey(publicKeyBase64: string): string
  verifyMailGroupKeyChain(
    groupId: string,
    firstSignerBase64: string,
    lists: { data: string; signature: string }[],
    handovers: string[],
  ): GroupKeyChainViewJs
  signMailGroupKeyList(holder: GroupSignerHolderJs, list: unknown): unknown
  newMailGroupSigner(
    groupId: string,
    members: GroupKeyMember[],
    list: unknown,
    outgoing: GroupSignerHolderJs | undefined,
    previousListHash: string | undefined,
  ): { publicKey: string; shares: string[]; keyList: unknown; handover?: string }
  reshareMailGroupSigner(holder: GroupSignerHolderJs, members: GroupKeyMember[]): string[]
  signMailKeyList(
    identityRoot: IdentityRoot,
    list: import('./mailKey').MailKeyListInput,
  ): import('./mailKey').SignedMailKeyList
  verifyMailKeyList(
    dataBase64: string,
    signatureBase64: string,
    authorityPublicKeyBase64: string,
    previousDataBase64?: string,
    previousSignatureBase64?: string,
  ): import('./mailKey').SignedMailKeyList
  makeMailForwarding(
    masterKeys: MasterKeys,
    binding: string,
    forwarderAddress: string,
    envelopeBase64: string,
    fingerprintHex: string,
    forwardeeAddress: string,
    forwardeePublicKeyBase64: string,
    forwardingId: string,
    createdAtSecs: number,
    expiresAtSecs: number,
  ): import('./mailKey').MailForwardingMaterial
  acceptMailForwarding(
    masterKeys: MasterKeys,
    binding: string,
    forwardeeAddress: string,
    envelopeBase64: string,
    fingerprintHex: string,
    forwarderAddress: string,
    forwarderPublicKeyBase64: string,
    forwardingId: string,
    nowSecs: number,
    activation: string,
  ): import('./mailKey').AcceptedMailForwarding
  openForwardedMailMessage(
    masterKeys: MasterKeys,
    binding: string,
    address: string,
    envelopeBase64: string,
    fingerprintHex: string,
    message: Uint8Array,
    senderPublicKeyBase64?: string,
  ): { data: Uint8Array; signed: boolean; verified: boolean; free(): void }
  openMailMessage(
    masterKeys: MasterKeys,
    binding: string,
    address: string,
    envelopeBase64: string,
    fingerprintHex: string,
    message: Uint8Array,
    senderPublicKeyBase64?: string,
  ): { data: Uint8Array; signed: boolean; verified: boolean; free(): void }
  encryptMailMessage(
    masterKeys: MasterKeys,
    binding: string,
    address: string,
    envelopeBase64: string,
    fingerprintHex: string,
    recipientPublicKeys: string[],
    plaintext: Uint8Array,
  ): { keyPackets: string[]; dataPacket: Uint8Array; free(): void }
  inspectExternalMailKey(publicKey: Uint8Array, address: string): { publicKey: string; fingerprint: string; createdAt: number }
  describeExternalMailKey(publicKey: Uint8Array): { publicKey: string; fingerprint: string; createdAt: number }
  describeExternalMailKeyDetails(publicKey: Uint8Array, address: string): import('./mailKey').ExternalMailKeyDetails
  encryptMailPgp(
    masterKeys: MasterKeys,
    binding: string,
    address: string,
    envelopeBase64: string,
    fingerprintHex: string,
    recipientPublicKeys: string[],
    plaintext: Uint8Array,
  ): string
  verifyMailDetachedSignature(signature: Uint8Array, content: Uint8Array, signerPublicKeyBase64: string): boolean
  verifyMailCleartext(message: string, signerPublicKeyBase64?: string): { text: string; verified: boolean }
  sealAccountRecord(
    plaintextBase64: string,
    keyBase64: string,
    purpose: number,
    generation: number,
    binding: string,
  ): string
  openAccountRecord(
    envelopeBase64: string,
    keyBase64: string,
    expectedPurpose: number,
    binding: string,
  ): string
  openAccountRecordWithMasterKeys(envelopeBase64: string, masterKeys: MasterKeys, expectedPurpose: number, binding: string): string
  openMasterKeys(masterKeyBase64: string, envelopeBase64: string, binding: string, keyring: string[]): string
  createChatBackupSignerAuthorization(
    identityRoot: IdentityRoot,
    backupRootBase64: string,
    backupIncarnationId: string,
    createdAtUnix: bigint,
  ): unknown
  verifyChatBackupMetadata(
    signerAuthorization: unknown,
    manifest: unknown,
    identityRoot: IdentityRoot,
    backupRootBase64: string,
    expectedBackupIncarnationId: string,
  ): { signerAuthorizationDigest: string; manifestDigest?: string }
  encodeChatBackupPlaintext(value: unknown, purpose: number): string
  decodeChatBackupPlaintext(plaintextBase64: string, purpose: number): unknown
  sealChatBackupObject(
    plaintextBase64: string,
    backupRootBase64: string,
    accountIncarnationId: string,
    backupIncarnationId: string,
    purpose: number,
    objectId: string,
    sourceDeviceId: number,
    deviceSequence: bigint,
    previousSegmentDigest: string,
  ): string
  openChatBackupObject(
    objectBase64: string,
    backupRootBase64: string,
    accountIncarnationId: string,
    backupIncarnationId: string,
    purpose: number,
    objectId: string,
    sourceDeviceId: number,
    deviceSequence: bigint,
    previousSegmentDigest: string,
  ): string
  signChatBackupManifest(
    unsignedManifest: unknown,
    backupRootBase64: string,
    accountIncarnationId: string,
    backupIncarnationId: string,
  ): unknown
  prepareChatBackupMedia(
    backupRootBase64: string,
    accountIncarnationId: string,
    backupIncarnationId: string,
    stableSourceBinding: string,
    sourceCiphertextBytes: bigint,
  ): {
    mediaId: string
    outerEncryptionKey: string
    paddedPlaintextBytes: number
  }
  sealDriveEnvelope(
    plaintextBase64: string,
    rootKeyBase64: string,
    purpose: number,
    epoch: number,
    revision: bigint,
    objectId: string,
    parentId: string,
  ): string
  openDriveEnvelope(
    envelopeBase64: string,
    rootKeyBase64: string,
    expectedPurpose: number,
    expectedEpoch: number,
    expectedRevision: bigint,
    expectedObjectId: string,
    expectedParentId: string,
  ): string
  /** An owned folder's key at `epoch`, sealed for its owner under their Drive root of `driveGeneration`. */
  sealOwnerCollectionKey(
    collectionKeyBase64: string,
    driveRootBase64: string,
    driveGeneration: number,
    collectionId: string,
    ownerId: string,
    epoch: number,
  ): string
  openOwnerCollectionKey(
    envelopeBase64: string,
    driveRootBase64: string,
    driveGeneration: number,
    collectionId: string,
    ownerId: string,
    epoch: number,
  ): string
  /** A public link's key, sealed for its owner under their Drive root of `driveGeneration`. */
  sealOwnerLinkKey(linkKeyBase64: string, driveRootBase64: string, driveGeneration: number, linkId: string, ownerId: string): string
  openOwnerLinkKey(envelopeBase64: string, driveRootBase64: string, driveGeneration: number, linkId: string, ownerId: string): string
  deriveLinkPassword(secretBase64: string, password: string, saltBase64: string, operations: number, memory: number, linkId: string): { proof: string; wrapKey: string }
  protectLinkPassword(
    secretBase64: string,
    password: string,
    linkKeyBase64: string,
    linkId: string,
    ownerId: string,
    keyRevision: number,
  ): { salt: string; operations: number; memory: number; verifier: string; linkKeyEnvelope: string }
  openLinkPasswordKey(envelopeBase64: string, wrapKeyBase64: string, linkId: string, ownerId: string, keyRevision: number): string
  sealOwnerLinkSecret(secretBase64: string, password: string, driveRootBase64: string, driveGeneration: number, linkId: string, ownerId: string): string
  openOwnerLinkSecret(envelopeBase64: string, driveRootBase64: string, driveGeneration: number, linkId: string, ownerId: string): { secret: string; password: string }
  sealWhiteboardAsset(
    plaintextBase64: string,
    fileKeyBase64: string,
    fileId: string,
    assetId: string,
    generation: number,
  ): string
  openWhiteboardAsset(
    envelopeBase64: string,
    fileKeyBase64: string,
    expectedFileId: string,
    expectedAssetId: string,
    expectedGeneration: number,
  ): string
  sealThumbnail(
    imageBase64: string,
    format: number,
    width: number,
    height: number,
    variant: string,
    fileKeyBase64: string,
    fileId: string,
    revisionId: string,
    generation: number,
  ): string
  openThumbnail(
    envelopeBase64: string,
    variant: string,
    fileKeyBase64: string,
    expectedFileId: string,
    expectedRevisionId: string,
    expectedGeneration: number,
  ): { format: number; width: number; height: number; image: string }
  /** Where everything sits in an object of a block family (`drive`, `chatMedia`, `chatBackupMedia`). */
  blockLayout(family: string): { headerBytes: number; blockSize: number; blockOverhead: number; trailerBytes: number }
  /** The sealed manifest's length a trailer (the object's last bytes) names. */
  blockTrailerManifestLength(family: string, trailer: Uint8Array): number
  /**
   * A reader of the Drive revision its metadata commits to: the header must
   * name that revision, the sealed manifest must have that digest and size.
   * Blocks open by index, each checked against the manifest's hash first.
   */
  driveBlockReader(
    fileKeyBase64: string,
    expectedFileId: string,
    expectedGeneration: number,
    contentRevisionId: string,
    contentManifestSha256: string,
    size: number,
    header: Uint8Array,
    sealedManifest: Uint8Array,
  ): WasmBlockReader
  /** A Chat attachment's block encryptor (`KUTPCM2`, unsigned: the descriptor commits to its manifest). */
  chatMediaBlockEncryptor(attachmentKeyBase64: string, attachmentId: string, size: number): WasmBlockEncryptor
  /** A reader of a Chat attachment whose sealed manifest has the descriptor's digest. */
  chatMediaBlockReader(
    attachmentKeyBase64: string,
    expectedAttachmentId: string,
    expectedManifestSha256: string,
    header: Uint8Array,
    sealedManifest: Uint8Array,
  ): WasmBlockReader
  /**
   * The backup copy of a Chat attachment's ciphertext (`KUTPBM2`): its media
   * id and key derived from the backup root and the source's binding. Fed
   * the source, then zeros up to `size` (the padded length).
   */
  chatBackupMediaBlockEncryptor(
    backupRootBase64: string,
    accountIncarnationId: string,
    backupIncarnationId: string,
    stableSourceBinding: string,
    sourceBytes: number,
  ): WasmBlockEncryptor
  /** A reader of a backup media copy whose sealed manifest is the one the backup's index names. */
  chatBackupMediaBlockReader(
    backupRootBase64: string,
    expectedAccountIncarnationId: string,
    expectedBackupIncarnationId: string,
    expectedMediaId: string,
    expectedManifestSha256: string,
    header: Uint8Array,
    sealedManifest: Uint8Array,
  ): WasmBlockReader
  /** A Drive revision's block encryptor (docs/plans/drive-block-format.md §2). */
  driveBlockEncryptor(fileKeyBase64: string, fileId: string, revisionId: string, generation: number, size: number): WasmBlockEncryptor
  /** A whole Drive revision sealed at once, signed by the uploader. */
  driveSealFile(
    plaintext: Uint8Array,
    fileKeyBase64: string,
    fileId: string,
    revisionId: string,
    generation: number,
    identityRootBase64: string,
    uploaderAccountId: string,
    uploaderIncarnationId: string,
  ): { bytes: Uint8Array; manifestSha256: string; free(): void }
  /** One revision's content record (id, manifest digest, size), sealed under the file key of `generation`. */
  sealRevisionContent(
    fileKeyBase64: string,
    fileId: string,
    revisionId: string,
    manifestSha256: string,
    size: number,
    generation: number,
  ): string
  /** Opens a revision's content record for exactly this file, revision and key generation. */
  openRevisionContent(
    envelopeBase64: string,
    fileKeyBase64: string,
    expectedFileId: string,
    expectedRevisionId: string,
    expectedGeneration: number,
  ): { revisionId: string; manifestSha256: string; size: number }
  /** A whole Drive revision opened against its metadata's content commitment. */
  driveOpenFile(
    object: Uint8Array,
    fileKeyBase64: string,
    expectedFileId: string,
    expectedGeneration: number,
    contentRevisionId: string,
    contentManifestSha256: string,
    size: number,
  ): {
    /** The plaintext, handed over once. */
    takeBytes(): Uint8Array
    readonly signerAccountId: string | undefined
    readonly signerIncarnationId: string | undefined
    /** Whether the manifest's signature is by this Drive signing public key (base64). */
    signedBy(driveSigningPublicKeyBase64: string): boolean
    free(): void
  }
  sealChatAttachmentLedger(
    plaintextBase64: string,
    masterKeys: MasterKeys,
    binding: string,
    entityId: string,
    revision: number,
  ): string
  openChatAttachmentLedger(
    envelopeBase64: string,
    masterKeys: MasterKeys,
    binding: string,
    entityId: string,
  ): { plaintext: string; revision: number }
  encodeChatAttachmentLedgerEntry(entry: unknown): string
  decodeChatAttachmentLedgerEntry(entryBase64: string): unknown
  sealCollabFrame(
    plaintextBase64: string,
    fileKeyBase64: string,
    kind: number,
    keyGeneration: number,
    docKeyId: number,
    fileId: string,
    deviceId: number,
    manifestSequence: string,
    sequence: string,
  ): string
  /** What the device's frame key signs: the frame under its sender account (`aci:<uuid>@<server>`). */
  collabFrameSigningBytes(frameBase64: string, senderAccount: string): string
  /** A frame as a server delivers it (the sender account's bytes, then the packed frame). */
  deliveredCollabFrame(deliveredBase64: string): { sender: string; frame: string }
  /** Whether `senderAccount` signed the frame with `frameKeyBase64` (its manifest's key for the frame's device). */
  verifyCollabFrame(frameBase64: string, senderAccount: string, frameKeyBase64: string): boolean
  attachCollabFrameSignature(frameBase64: string, signatureBase64: string): string
  openCollabFrame(
    frameBase64: string,
    fileKeyBase64: string,
    expectedFileId: string,
    expectedKeyGeneration: number,
  ): {
    kind: number
    keyGeneration: number
    docKeyId: number
    deviceId: number
    manifestSequence: string
    sequence: string
    plaintext: string
  }
  /**
   * The account's next manifest with `entry` listed (in place of any entry
   * of its id), signed with the authority the master key derives; `head`
   * null starts the account's first manifest, naming `account`.
   */
  listDeviceInManifest(
    head: unknown,
    entry: unknown,
    issuedAt: string,
    identityRoot: IdentityRoot,
    account: string,
  ): unknown
  /** The account's next manifest without `deviceIds`, signed as above; it keeps at least one device. */
  removeDevicesFromManifest(head: unknown, deviceIds: Uint32Array, issuedAt: string, identityRoot: IdentityRoot): unknown
  checkOwnManifestHead(pin: unknown, head: unknown, identityRoot: IdentityRoot, account: string): unknown
  /** The capability codes a device of `kind` of this build lists in its manifest entry. */
  deviceCapabilities(kind: string, chat: boolean): Uint16Array
  collabFrameKeyGeneration(frameBase64: string): number
  sealPreviousFileKey(
    previousKeyBase64: string,
    keyBase64: string,
    fileId: string,
    generation: number,
  ): string
  fileKeyAt(
    currentKeyBase64: string,
    fileId: string,
    generation: number,
    chain: { generation: number; previousKeyEnvelope: string }[],
    wanted: number,
  ): string
  sealPreviousCollectionKey(
    previousKeyBase64: string,
    keyBase64: string,
    collectionId: string,
    ownerAccountId: string,
    epoch: number,
  ): string
  unlockCollectionKeyring(
    currentKeyBase64: string,
    collectionId: string,
    ownerAccountId: string,
    ownerAuthorityPublicKeyBase64: string,
    chain: { epoch: number; epochStatement: string; previousKeyEnvelope?: string }[],
  ): string[]
  createCollectionEpochStatement(
    identityRoot: IdentityRoot,
    collectionKeyBase64: string,
    collectionId: string,
    ownerAccountId: string,
    epoch: number,
    previousStatementHash: string,
  ): string
  verifyCollectionEpochStatement(
    statementBase64: string,
    authorityPublicKeyBase64: string,
    collectionKeyBase64: string,
    expectedCollectionId: string,
    expectedOwnerUserId: string,
    expectedEpoch: number,
    expectedPreviousStatementHash: string,
  ): string
  sealNamedShareEnvelope(
    collectionKeyBase64: string,
    identityRoot: IdentityRoot,
    recipientXwingPublicKeyBase64: string,
    collectionId: string,
    epoch: number,
    sender: { server: string; accountId: string },
    senderIncarnationId: string,
    recipient: { server: string; accountId: string },
    recipientIncarnationId: string,
  ): string
  openNamedShareEnvelope(
    envelopeBase64: string,
    senderSigningPublicKeyBase64: string,
    recipientHpkePrivateKeyBase64: string,
    expectedCollectionId: string,
    expectedEpoch: number,
    expectedSender: { server: string; accountId: string },
    expectedSenderIncarnationId: string,
    expectedRecipient: { server: string; accountId: string },
    expectedRecipientIncarnationId: string,
  ): string
  sealFileShareEnvelope(
    fileKeyBase64: string,
    identityRoot: IdentityRoot,
    recipientXwingPublicKeyBase64: string,
    fileId: string,
    generation: number,
    sender: { server: string; accountId: string },
    senderIncarnationId: string,
    recipient: { server: string; accountId: string },
    recipientIncarnationId: string,
  ): string
  openFileShareEnvelope(
    envelopeBase64: string,
    senderSigningPublicKeyBase64: string,
    recipientHpkePrivateKeyBase64: string,
    expectedFileId: string,
    expectedGeneration: number,
    expectedSender: { server: string; accountId: string },
    expectedSenderIncarnationId: string,
    expectedRecipient: { server: string; accountId: string },
    expectedRecipientIncarnationId: string,
  ): string
  liveLocationSeal(
    keyBase64: string,
    streamIdHex: string,
    counter: number,
    lat: number,
    lon: number,
    accuracyM: number,
    atMs: number,
  ): string
  canonicalFileMetadata(json: string): string
  driveFolderHashKey(firstFolderKeyBase64: string, collectionId: string): string
  /** From the account's Drive root. */
  driveTopLevelHashKey(driveRootBase64: string): string
  driveNameHash(hashKeyBase64: string, name: string): string
  driveContentHash(hashKeyBase64: string, contentSha256Base64: string): string
  driveCanonicalName(name: string): string
  yjsSeedClientId(fileId: string, content: Uint8Array): number
  sealPhotosLibrary(
    libraryJson: string,
    masterKeys: MasterKeys,
    binding: string,
    recordId: string,
    revision: number,
  ): string
  openPhotosLibrary(
    envelopeBase64: string,
    masterKeys: MasterKeys,
    binding: string,
    recordId: string,
  ): { plaintext: string; revision: number }
  ContentHasher: new () => { update(chunk: Uint8Array): void; finish(): string; free(): void }
  SuiteHasher: new () => { update(chunk: Uint8Array): void; finish(): Uint8Array; free(): void }
  signingKeyGenerate(): Uint8Array
  signingKeySign(privateKey: Uint8Array, message: Uint8Array): Uint8Array
  signingKeyVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean
  liveLocationOpen(keyBase64: string, streamIdHex: string, envelopeBase64: string): LiveLocationUpdate
  sealProfileKeyEnvelope(
    profileKeyBase64: string,
    identityRoot: IdentityRoot,
    recipientXwingPublicKeyBase64: string,
    sender: { server: string; accountId: string },
    senderIncarnationId: string,
    recipient: { server: string; accountId: string },
    recipientIncarnationId: string,
  ): string
  openProfileKeyEnvelope(
    envelopeBase64: string,
    senderSigningPublicKeyBase64: string,
    recipientHpkePrivateKeyBase64: string,
    expectedSender: { server: string; accountId: string },
    expectedSenderIncarnationId: string,
    expectedRecipient: { server: string; accountId: string },
    expectedRecipientIncarnationId: string,
  ): string
}

/** One opened live-location update. */
export interface LiveLocationUpdate {
  counter: number
  lat: number
  lon: number
  accuracyM: number
  atMs: number
}

let modulePromise: Promise<CryptoWasmModule> | null = null

/** The account head's keys and verified head (Rust `kutup_crypto::account_head`); kept in WASM. */
/** A verified account head (Rust `VerifiedHead`): each holder its own; free when done. */
export interface VerifiedAccountHeadHandle {
  anchor(): unknown
  head(): unknown
  copy(): VerifiedAccountHeadHandle
  free(): void
}

export interface AccountHeadCheckedHandle {
  status(): unknown
  takeVerified(): VerifiedAccountHeadHandle | undefined
  free(): void
}

export interface AccountHeadReanchoredHandle {
  record(): unknown
  takeVerified(): VerifiedAccountHeadHandle | undefined
  free(): void
}

export interface AccountHeadKeysHandle {
  writer(deviceId: string): string
  scope(scope: string, indexJson: string): unknown
  check(anchorJson: string | undefined, currentBase64: string, segmentJson: string | undefined): AccountHeadCheckedHandle
  reanchor(anchorJson: string, currentBase64: string, segmentJson: string | undefined, confirmed: boolean, atMs: number): AccountHeadReanchoredHandle
  checkIndex(verified: VerifiedAccountHeadHandle, scope: string, indexJson: string): unknown
  next(verified: VerifiedAccountHeadHandle, writer: string, scopesJson: string): string
  first(writer: string, scopesJson: string): string
  committed(verified: VerifiedAccountHeadHandle, sealedBase64: string): VerifiedAccountHeadHandle
  committedFirst(sealedBase64: string): VerifiedAccountHeadHandle
  localStateName(): string
  newLocalState(): unknown
  openLocalState(sealedBase64: string): unknown
  sealLocalState(stateJson: string): string
  advanceLocalState(stateJson: string, verified: VerifiedAccountHeadHandle, atMs: number): unknown
  reanchoredLocalState(stateJson: string, recordJson: string, verified: VerifiedAccountHeadHandle): unknown
  forgottenLocalState(stateJson: string, atMs: number): unknown
  free(): void
}

/** OPAQUE sign-in in progress (Rust `kutup_crypto::opaque`); the state stays in WASM. */
export interface OpaqueLoginHandle {
  readonly request: string
  finish(responseBase64: string): string
  openMasterKey(envelope: string, keyBinding: string): string
  /** Wipes the state and the export key. */
  close(): void
  free(): void
}

/** OPAQUE registration in progress (Rust `kutup_crypto::opaque`); the state stays in WASM. */
export interface OpaqueRegistrationHandle {
  readonly request: string
  finish(responseBase64: string): string
  sealMasterKey(masterKeyBase64: string, generation: number, keyBinding: string): string
  /** Wipes the state and the export key. */
  close(): void
  free(): void
}

declare const __KUTUP_CRYPTO_MAIL_WASM__: string | undefined
const MAIL_BASE =
  typeof __KUTUP_CRYPTO_MAIL_WASM__ === 'string' && /\/[0-9a-f]{16}$/.test(__KUTUP_CRYPTO_MAIL_WASM__) ? `/${__KUTUP_CRYPTO_MAIL_WASM__}` : null
let mailPromise: Promise<CryptoWasmModule> | null = null

/** OpenPGP is not in this app's runtimes (docs/plans/crypto-wasm-split.md): the app must list `crypto-mail`. */
export class MailRuntimeMissingError extends Error {
  constructor() {
    super("OpenPGP is not in this app's runtime")
    this.name = 'MailRuntimeMissingError'
  }
}

/**
 * The runtime with Mail's OpenPGP (docs/plans/crypto-wasm-split.md): the
 * app's own where it carries it (`crypto-mail` in Mail, `crypto-calendar` in
 * Calendar), else `crypto-mail` beside it, loaded the first time OpenPGP is
 * needed (Account's keys, a contact's keys). The two share no state: every
 * call takes its keys.
 */
export async function getMailCryptoWasm(): Promise<CryptoWasmModule> {
  if (BASE.startsWith('/crypto-mail-wasm') || BASE.startsWith('/crypto-calendar-wasm')) return getCryptoWasm()
  // Tests load the runtime built with OpenPGP under the base path.
  if (!MAIL_BASE) {
    if (BASE === '/crypto-wasm') return getCryptoWasm()
    throw new MailRuntimeMissingError()
  }
  if (!mailPromise) {
    const moduleUrl = `${MAIL_BASE}/kutup_crypto_wasm.js`
    mailPromise = retryLoad(async (n) => {
      const url = n === 0 ? moduleUrl : freshUrl(moduleUrl, n)
      const module = (await import(/* @vite-ignore */ url)) as CryptoWasmModule
      await module.default({ module_or_path: `${MAIL_BASE}/kutup_crypto_wasm_bg.wasm` })
      return module
    })
    mailPromise.catch(() => {
      mailPromise = null
    })
  }
  return mailPromise
}

declare const __KUTUP_CRYPTO_CALENDAR_WASM__: string | undefined
const CALENDAR_BASE =
  typeof __KUTUP_CRYPTO_CALENDAR_WASM__ === 'string' && /\/[0-9a-f]{16}$/.test(__KUTUP_CRYPTO_CALENDAR_WASM__) ? `/${__KUTUP_CRYPTO_CALENDAR_WASM__}` : null
let calendarPromise: Promise<CryptoWasmModule> | null = null

/**
 * The runtime with calendars: the app's own where it loads `crypto-calendar`
 * (Calendar), else `crypto-calendar` beside it, loaded the first time it is
 * needed (Mail, for an invitation: docs/plans/calendar-e4.md, Q-4). The two
 * share no state: every call takes its keys.
 */
export async function getCalendarCryptoWasm(): Promise<CryptoWasmModule> {
  if (!CALENDAR_BASE || CALENDAR_BASE === BASE) return getCryptoWasm()
  if (!calendarPromise) {
    const moduleUrl = `${CALENDAR_BASE}/kutup_crypto_wasm.js`
    calendarPromise = retryLoad(async (n) => {
      const url = n === 0 ? moduleUrl : freshUrl(moduleUrl, n)
      const module = (await import(/* @vite-ignore */ url)) as CryptoWasmModule
      await module.default({ module_or_path: `${CALENDAR_BASE}/kutup_crypto_wasm_bg.wasm` })
      return module
    })
    calendarPromise.catch(() => {
      calendarPromise = null
    })
  }
  return calendarPromise
}

export async function getCryptoWasm(): Promise<CryptoWasmModule> {
  if (!modulePromise) {
    // A fetch cut off by a network change is tried again, the script under
    // a fresh URL (the browser remembers a failed module); a failure is not
    // kept, so a later call starts over.
    modulePromise = retryLoad(async (n) => {
      const url = n === 0 ? MODULE_URL : freshUrl(MODULE_URL, n)
      const module = (await import(/* @vite-ignore */ url)) as CryptoWasmModule
      await module.default({ module_or_path: WASM_URL })
      return module
    })
    modulePromise.catch(() => {
      modulePromise = null
    })
  }
  return modulePromise
}
