// The PURE core of the file descriptor (SPEC §4.3): fixed binary
// codecs and structural validation, no crypto or seam dependency. One
// definition of the wire format, shared by descriptor.ts (host) and stitched
// verbatim into the guest bundle (scripts/build-guest.mjs). Synchronous and
// QuickJS-safe (Uint8Array only, no TextEncoder/Buffer).
//
// A file's index is an ordered list of these same descriptors (§4.3). Signing/verifying
// lives in descriptor.ts, not here — the author signature is checked from the public
// key alone, preserving keyless repair (§9).

import { bytesEqual, toHex, writeU32BE, readU32BE, concatBytes } from "./util.js";

export const BLOCK_ID_LEN = 32;
export const AUTH_TAG_LEN = 16;

// ── signed-format tags (SPEC §16) ──────────────────────────────────────────
// Every signed storage object opens with a distinct leading byte inside the
// signed `core`, so one type can never be replayed as another.
export const TAG_DESCRIPTOR = 0x01;
export const TAG_TOMBSTONE = 0x02; // reserved: the §25 block.tombstone (not yet implemented)
export const TAG_HEAD = 0x03;      // reserved: the §27.3 mutable file head (not yet implemented)

// ── chunk descriptor ───────────────────────────────────────────────────────

// ONE chunk shape, not two. `n = k + m` always, and `m` always means this chunk
// survives m losses (§4.1). At k=1, RS(1,m) parity ≡ the lone data block, so the
// descriptor simply LISTS that block m+1 times — multiplicity carries the replica
// count, no branch needed.
//
// `level` places the chunk in the file's index tree (§4.3) and doubles as the
// nonce domain (§4.4). `tailBytes` is how much of the chunk's plaintext is real, so
// each chunk trims by its own signed number.
export interface Descriptor {
  /** The author, filled in by parseSignedDescriptor from the envelope — the core
   *  never carries it. Absent until there is an envelope to take it from. */
  authorPk?: Uint8Array;
  level: number;        // 0 = file body, ℓ > 0 = index over level ℓ−1 (also the nonce domain)
  k: number;            // data blocks (0..k are data rows)
  m: number;            // losses this chunk survives: m parity blocks, or m extra replicas
  blockSize: number;
  tailBytes: number;    // real plaintext bytes in this chunk; the rest is zero padding
  group: string;        // the group the author placed it in; each holder reads it against its own groups
  authTag: Uint8Array;  // AES-256-GCM tag over this chunk's padded ciphertext
  blockIds: Uint8Array[]; // k + m ids by generator-row index; a k=1 chunk repeats its one id
}

const FIXED_HEAD = 13; // tag,level,k,m (4) + blockSize (4) + tailBytes (4) + n (1)
// The shortest core: a one-character group and no ids.
export const MIN_CORE = FIXED_HEAD + 2 + AUTH_TAG_LEN;

// A group name is local to each node's groups but travels in the signed descriptor, so it
// is kept to a short ASCII set that encodes the same everywhere (QuickJS has no TextEncoder).
// 64 characters fit a 32-byte id in hex, for groups kept by something that names them the
// same on every node.
export const GROUP_MAX = 64;
export function validGroupName(name: unknown): name is string {
  return typeof name === "string" && name.length >= 1 && name.length <= GROUP_MAX && /^[A-Za-z0-9._-]+$/.test(name);
}
export function groupBytes(name: string): Uint8Array {
  if (!validGroupName(name)) throw new Error("group: a name is 1-" + GROUP_MAX + " characters of A-Z a-z 0-9 . _ -");
  const out = new Uint8Array(name.length);
  for (let i = 0; i < name.length; i++) out[i] = name.charCodeAt(i);
  return out;
}
export function groupName(bytes: Uint8Array): string {
  let s = "";
  for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  if (!validGroupName(s)) throw new Error("group: malformed name");
  return s;
}

/** The descriptor's signed core — the bytes the author signs over (§4.3). Leads with
 *  the descriptor format tag (§16):
 *  [tag][level][k][m][blockSize u32][tailBytes u32][n][groupLen][group][authTag 16][ids]. */
export function encodeDescriptorCore(d: Descriptor): Uint8Array {
  const n = d.blockIds.length;
  if (n !== d.k + d.m) throw new Error("descriptor: blockIds.length must be k+m");
  if (d.tailBytes > d.k * d.blockSize) throw new Error("descriptor: tailBytes exceeds the chunk");
  if (d.authTag.length !== AUTH_TAG_LEN) throw new Error(`descriptor: authTag must be ${AUTH_TAG_LEN} bytes`);
  const group = groupBytes(d.group);
  const head = new Uint8Array(FIXED_HEAD + 1 + group.length + AUTH_TAG_LEN);
  head[0] = TAG_DESCRIPTOR; // leading format tag (§16)
  head[1] = d.level;
  head[2] = d.k;
  head[3] = d.m;
  writeU32BE(head, 4, d.blockSize);
  writeU32BE(head, 8, d.tailBytes);
  head[12] = n;
  head[FIXED_HEAD] = group.length;
  head.set(group, FIXED_HEAD + 1);
  head.set(d.authTag, FIXED_HEAD + 1 + group.length);
  return concatBytes([head, ...d.blockIds]);
}

export function decodeDescriptorCore(core: Uint8Array): Descriptor {
  if (core.length < MIN_CORE || core[0] !== TAG_DESCRIPTOR) throw new Error("descriptor: bad core");
  const level = core[1], k = core[2], m = core[3];
  const blockSize = readU32BE(core, 4);
  const tailBytes = readU32BE(core, 8);
  if (k < 1) throw new Error("descriptor: k must be >= 1");
  if (blockSize < 1) throw new Error("descriptor: blockSize must be >= 1");
  if (tailBytes > k * blockSize) throw new Error("descriptor: tailBytes exceeds the chunk");
  const n = core[12];
  if (n !== k + m) throw new Error("descriptor: n must be k+m");
  const groupLen = core[FIXED_HEAD];
  const head = FIXED_HEAD + 1 + groupLen + AUTH_TAG_LEN;
  if (groupLen < 1 || groupLen > GROUP_MAX || core.length !== head + n * BLOCK_ID_LEN) throw new Error("descriptor: truncated");
  const group = groupName(core.subarray(FIXED_HEAD + 1, FIXED_HEAD + 1 + groupLen));
  const authTag = core.slice(head - AUTH_TAG_LEN, head);
  const blockIds: Uint8Array[] = [];
  for (let i = 0; i < n; i++) blockIds.push(core.slice(head + i * BLOCK_ID_LEN, head + (i + 1) * BLOCK_ID_LEN));
  return { level, k, m, blockSize, tailBytes, group, authTag, blockIds };
}

export interface SignedDescriptor {
  authorPk: Uint8Array;
  sig: Uint8Array;
  core: Uint8Array;
  descriptor: Descriptor;
}

export function parseSignedDescriptor(env: Uint8Array): SignedDescriptor {
  if (env.length < 32 + 64 + MIN_CORE) throw new Error("signed descriptor: too short");
  const authorPk = env.slice(0, 32);
  const sig = env.slice(32, 96);
  const core = env.slice(96);
  const descriptor = decodeDescriptorCore(core);
  descriptor.authorPk = authorPk;
  return { authorPk, sig, core, descriptor };
}

// ASCII "seedstore:block\0", followed by a fixed-size public key and the ciphertext.
const BLOCK_DOMAIN = new Uint8Array([115,101,101,100,115,116,111,114,101,58,98,108,111,99,107,0]);

/** Domain-separated block identity. The author is inseparable from the bytes,
 *  so re-signing someone else's descriptor cannot claim their stored ids. */
export function blockHashInput(authorPk: Uint8Array, bytes: Uint8Array): Uint8Array {
  return concatBytes(blockHashParts(authorPk, bytes));
}

/** The same, as the pieces that go back to back: a host call takes them as they are. */
export function blockHashParts(authorPk: Uint8Array, bytes: Uint8Array): Uint8Array[] {
  if (authorPk.length !== 32) throw new Error("block id: author key must be 32 bytes");
  return [BLOCK_DOMAIN, authorPk, bytes];
}

/** The nonce's domain byte is the chunk's index-tree LEVEL (§4.3/§4.4): 0 is the file's
 *  own ciphertext, ℓ > 0 an index chunk over level ℓ−1. */
export const LEVEL_BODY = 0;

/** 12-byte nonce = [level u8][chunk index u32 BE][0…] (§4.4). A fresh random K per
 *  file makes this deterministic per-file namespace unique; level separates index data. */
export function chunkNonce(level: number, index: number): Uint8Array {
  const n = new Uint8Array(12);
  n[0] = level & 0xff;
  writeU32BE(n, 1, index >>> 0);
  return n;
}

/** Does this chunk's descriptor list the given block_id? Every peer that
 *  accepts a block checks block_id ∈ block_ids (§4.3). */
export function descriptorContains(d: Descriptor, blockId: Uint8Array): boolean {
  return d.blockIds.some((id) => bytesEqual(id, blockId));
}

// ── descriptor-derived geometry (§4.1, §8, §9) ───────────────────────────────
// Everything a reader or a repairer needs beyond the ids themselves is computed from
// the signed (k, m, id list) here, so it can never be a deployment knob that drifts
// out of step with the chunk it describes. A cohort running mixed geometry (§4.1) is
// therefore repaired correctly chunk by chunk, from each chunk's own bytes.

/** How many copies of each DISTINCT listed block a healthy chunk wants, on distinct
 *  peers (§4.1, §10). A coded chunk lists each of its k + m blocks once, so each wants
 *  one holder and the parity is its redundancy; a k = 1 chunk lists its lone block
 *  m + 1 times, so multiplicity *is* the replica count. Keyed by id hex. */
export function copyTargets(d: Descriptor): Map<string, number> {
  const want = new Map<string, number>();
  for (const id of d.blockIds) {
    const h = toHex(id);
    want.set(h, (want.get(h) ?? 0) + 1);
  }
  return want;
}

/** The chunk's loss margin: how many further losses it survives right now, given
 *  each listed block's live-holder count. Each distinct block contributes at most
 *  the copies the descriptor asked for (over-replication can't inflate it); the
 *  sum minus k is the spare — m when fully healthy, 0 one loss from death (§8). */
export function lossMargin(d: Descriptor, copies: number[]): number {
  const live = new Map<string, number>();
  for (let i = 0; i < d.blockIds.length; i++) live.set(toHex(d.blockIds[i]), copies[i] ?? 0);
  let usable = 0;
  for (const [h, want] of copyTargets(d)) usable += Math.min(live.get(h) ?? 0, want);
  return usable - d.k;
}

/** The low-water mark, in loss margin: repair fires while the margin is below ⌈m/2⌉ —
 *  half the redundancy spent — never waiting until the chunk is one loss from death
 *  (§8, §9). For a coded chunk that is the familiar `live_blocks < k + ⌈m/2⌉`. */
export function lowWaterMargin(d: Descriptor): number {
  return Math.ceil(d.m / 2);
}

// ── the index list (§4.3) ────────────────────────────────────────────────────
// A file's index level is its ordered signed descriptors, length-prefixed so the
// list is self-delimiting, with no header of its own. Encrypted and chunked by
// the same window/chunk path as the file body, so it has no size ceiling.

export function encodeDescriptorList(envelopes: Uint8Array[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const env of envelopes) {
    const len = new Uint8Array(4);
    writeU32BE(len, 0, env.length);
    parts.push(len, env);
  }
  return concatBytes(parts);
}

export function decodeDescriptorList(buf: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let o = 0;
  while (o < buf.length) {
    if (o + 4 > buf.length) throw new Error("descriptor list: truncated length");
    const len = readU32BE(buf, o); o += 4;
    if (len === 0 || o + len > buf.length) throw new Error("descriptor list: truncated entry");
    out.push(buf.slice(o, o + len)); o += len;
  }
  if (out.length === 0) throw new Error("descriptor list: empty");
  return out;
}
