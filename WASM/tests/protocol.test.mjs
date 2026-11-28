// The batched OFFER/FETCH wire (host/protocol.ts) and the holder's batched
// admission (admitBatch): pure encode/decode round trips, and the holder
// evaluating a whole OFFER batch at once (the §6 sibling rule declines a
// sibling pair, §14 quota declines the tail once spent). Every offered or
// stored block carries its signed descriptor (§4.3) — no descriptor-less entry
// is admitted, on the wire or in the holder; tests below cover both refusals.

import {
  encodeOfferBatch, decodeOfferBatch, encodeMask, decodeMask, encodeHaveReq,
  encodeStoreBatch, decodeStoreBatch,
  encodeFetchBatchReq, decodeFetchBatchReq, encodeFetchBatchRes, decodeFetchBatchRes,
  FETCH_UNANSWERED, MsgType,
  VERDICT_ACCEPTED, VERDICT_DECLINED, VERDICT_QUOTA, VERDICT_SIBLING, VERDICT_DESCRIPTOR, VERDICT_ALLOWANCE,
  VERDICT_NOT_AUTHOR, encodeRepairReq, encodeGroups, decodeGroups,
} from "../build/host/protocol.js";
import { TIER_CACHE, TIER_COMMITTED, encodeStoreTag } from "../build/host/store-record.js";
import { signDescriptor } from "../build/host/descriptor.js";
import {
  loadSodium, loadWasmBytes, LoopbackNetwork, createConnectedCohort,
} from "../build/host/node.js";
import { bytesEqual, fromHex, toHex } from "../build/host/util.js";
import { oracle, plantBlock } from "./helpers.mjs";

const TIMEOUT = 200;

function typed(type, data) {
  const out = new Uint8Array(1 + data.length);
  out[0] = type; out.set(data, 1);
  return out;
}

function id(seed) {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = (i * 7 + seed * 13) & 255;
  return out;
}
function bytes(n, seed) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + seed * 7) & 255;
  return out;
}

export async function run(t) {
  const authTag = () => new Uint8Array(16);
  t.group("a node's groups round-trip Op.GROUPS, with current and retired keys (§5.1)");
  {
    const k1 = "01".repeat(32), k2 = "02".repeat(32), k3 = "03".repeat(32), id = "ab".repeat(32);
    const back = decodeGroups(encodeGroups({ friends: [k1, k2], [id]: { keys: [k2], retired: [k1, k3] } }));
    t.eq([...back.get("friends").keys].join(), [k1, k2].join(), "a group given as keys alone keeps them as its current keys");
    t.eq(back.get("friends").retired.size, 0, "and has no retired keys");
    t.eq([...back.get(id).keys].join(), k2, "a 64-character name carries its current keys");
    t.eq([...back.get(id).retired].join(), [k1, k3].join(), "and its retired keys");
    let err = null;
    try { decodeGroups(encodeGroups({ x: [k1] }).subarray(0, 30)); } catch (x) { err = x; }
    t.ok(err && /truncated/.test(err.message), "a cut-off encoding is refused");
    err = null;
    try { encodeGroups({ ["a".repeat(65)]: [k1] }); } catch (x) { err = x; }
    t.ok(err !== null, "a name of 65 characters is refused");
  }

  t.group("OFFER batch + accept-mask round-trip the wire");
  {
    const offers = [
      { blockId: id(1), descriptor: bytes(168, 9) },
      { blockId: id(2), descriptor: bytes(136, 5) },
      { blockId: id(3), descriptor: bytes(40, 3) },
    ];
    const back = decodeOfferBatch(encodeOfferBatch(offers));
    t.eq(back.length, offers.length, "every offer survives the batch");
    let same = true;
    for (let i = 0; i < offers.length; i++) {
      same &&= bytesEqual(back[i].blockId, offers[i].blockId) && bytesEqual(back[i].descriptor, offers[i].descriptor);
    }
    t.ok(same, "blockId and the variable-length descriptor round-trip — an entry carries no size, the descriptor's signed blockSize is the geometry");

    const mask = [VERDICT_ACCEPTED, VERDICT_DECLINED, VERDICT_ACCEPTED];
    t.ok(decodeMask(encodeMask(mask)).every((v, i) => v === mask[i]), "accept-mask round-trips");
  }

  t.group("STORE batch + stored-mask round-trip the wire");
  {
    const stores = [
      { blockId: id(40), descriptor: bytes(168, 2), bytes: bytes(1000, 1) },
      { blockId: id(41), descriptor: bytes(136, 5), bytes: bytes(7, 5) },
      { blockId: id(42), descriptor: bytes(40, 4), bytes: bytes(50000, 3) },
    ];
    const back = decodeStoreBatch(encodeStoreBatch(stores));
    t.eq(back.length, stores.length, "every store survives the batch");
    let same = true;
    for (let i = 0; i < stores.length; i++) {
      same &&= bytesEqual(back[i].blockId, stores[i].blockId) && bytesEqual(back[i].bytes, stores[i].bytes)
        && bytesEqual(back[i].descriptor, stores[i].descriptor);
    }
    t.ok(same, "blockId, descriptor, and variable-length bytes all round-trip");
    const mask = [VERDICT_ACCEPTED, VERDICT_ACCEPTED, VERDICT_DECLINED];
    t.ok(decodeMask(encodeMask(mask)).every((v, i) => v === mask[i]), "stored-mask round-trips");
  }

  // The descriptor is mandatory on the wire, not merely expected: §4.3 says every peer
  // that accepts a block first verifies its descriptor, which only holds if a
  // descriptor-less entry cannot be expressed. Both decoders reject one as malformed —
  // hand-framed here, since the encoders cannot produce it.
  t.group("the wire refuses a descriptor-less entry outright (§4.3)");
  {
    const offerEntry = new Uint8Array(4 + 32 + 4); // [count 1][blockId][dlen 0]
    offerEntry[3] = 1;
    offerEntry.set(id(7), 4);
    let threw = false;
    try { decodeOfferBatch(offerEntry); } catch { threw = true; }
    t.ok(threw, "an OFFER entry with a zero-length descriptor is a decode error");

    const storeEntry = new Uint8Array(4 + 32 + 4 + 4); // [count 1][blockId][dlen 0][blen 0]
    storeEntry[3] = 1;
    storeEntry.set(id(7), 4);
    threw = false;
    try { decodeStoreBatch(storeEntry); } catch { threw = true; }
    t.ok(threw, "a STORE entry with a zero-length descriptor is a decode error");
  }

  t.group("FETCH batch req + res round-trip, present / absent / unanswered blocks");
  {
    const ids = [id(10), id(11), id(12), id(13)];
    t.ok(decodeFetchBatchReq(encodeFetchBatchReq(ids)).every((x, i) => bytesEqual(x, ids[i])), "id list round-trips");

    // A genuine miss (null → ABSENT), a held-but-capped block (FETCH_UNANSWERED, re-ask),
    // and two present blocks — every found-byte state on one wire.
    const blocks = [bytes(500, 1), null, FETCH_UNANSWERED, bytes(32 * 1024, 2)];
    const back = decodeFetchBatchRes(encodeFetchBatchRes(blocks));
    t.eq(back.length, 4, "one entry per requested id");
    t.ok(back[0] && bytesEqual(back[0], blocks[0]), "present block round-trips");
    t.eq(back[1], null, "absent block decodes as null");
    t.eq(back[2], FETCH_UNANSWERED, "unanswered block decodes as the re-ask marker");
    t.ok(back[3] && bytesEqual(back[3], blocks[3]), "second present (large) block round-trips");
  }

  // ── holder-side batched admission (StorageNode.admitBatch over the transport) ──
  const sodium = await loadSodium();
  const wasm = await loadWasmBytes();

  t.group("a cold holder indexes more records than the host-call concurrency cap");
  {
    const net = new LoopbackNetwork();
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, timeoutMs: TIMEOUT });
    try {
      // The host admits 256 unresolved host calls per realm. A cold index that launched
      // one fs call per record in a single Promise.all would make record 257 throw
      // at initialization, and every HAVE/OFFER would return an empty reply.
      for (let i = 0; i < 257; i++) {
        const hex = i.toString(16).padStart(64, "0");
        b.fs.put(hex + ".tag", encodeStoreTag(TIER_COMMITTED, a.identity.publicKey, "cohort"));
        b.fs.put(hex + ".rec", new Uint8Array(4));
      }
      const known = fromHex((256).toString(16).padStart(64, "0"));
      const absent = new Uint8Array(32).fill(255);
      const mask = decodeMask(await a.request(b.peerId, typed(MsgType.HAVE, encodeHaveReq([known, absent]))));
      t.eq(mask[0], VERDICT_ACCEPTED, "the 257th record is indexed after a bounded second fs/size round");
      t.eq(mask[1], VERDICT_DECLINED, "the holder returns a complete HAVE mask after the cold rebuild");
    } finally { a.close(); b.close(); net.close(); }
  }

  t.group("large OFFER batches preserve admission decisions across verification windows");
  {
    const net = new LoopbackNetwork();
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, timeoutMs: 2000 });
    try {
      const offers = Array.from({ length: 300 }, (_, i) => {
        const blockId = fromHex(i.toString(16).padStart(64, "0"));
        const descriptor = signDescriptor(sodium,
          { group: "cohort", level: 0, k: 1, m: 0, blockSize: 100, tailBytes: 100, authTag: authTag(), blockIds: [blockId] },
          a.identity.publicKey, a.identity.privateKey);
        return { blockId, descriptor };
      });
      offers.push(offers[0]); // provisional sibling state must span every verification window
      const forged = { blockId: offers[1].blockId, descriptor: offers[1].descriptor.slice() };
      forged.descriptor[32] ^= 1;
      offers.push(forged);
      const mask = decodeMask(await a.request(b.peerId, typed(MsgType.OFFER, encodeOfferBatch(offers))));
      t.eq(mask.length, 302, "more than 256 descriptors receive a complete verdict mask");
      t.ok(mask.slice(0, 300).every((v) => v === VERDICT_ACCEPTED), "every independent signed block is admitted");
      t.eq(mask[300], VERDICT_SIBLING, "a duplicate in a later verification window is declined");
      t.eq(mask[301], VERDICT_DESCRIPTOR, "a forged descriptor in the final window is rejected");
    } finally { a.close(); b.close(); net.close(); }
  }

  t.group("a holder evaluates the sibling rule over the whole OFFER batch");
  {
    const net = new LoopbackNetwork();
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, timeoutMs: TIMEOUT });
    try {
      // Two blocks of ONE chunk (siblings, §6), signed so the holder admits them.
      const sib0 = id(20), sib1 = id(21);
      const env = signDescriptor(sodium, { group: "cohort", level: 0, k: 1, m: 1, blockSize: 100, tailBytes: 100, authTag: authTag(), blockIds: [sib0, sib1] }, a.identity.publicKey, a.identity.privateKey);
      const offers = [
        { blockId: sib0, descriptor: env },
        { blockId: sib1, descriptor: env }, // sibling of sib0 — must not both pass
      ];
      const mask = decodeMask(await a.request(b.peerId, typed(MsgType.OFFER, encodeOfferBatch(offers))));
      t.eq(mask[0], VERDICT_ACCEPTED, "the holder accepts the first block of the chunk");
      t.eq(mask[1], VERDICT_SIBLING, "it declines the second — a sibling provisionally accepted in the same batch (§6)");
    } finally { a.close(); b.close(); }
  }

  t.group("concurrent STORE requests cannot race the authoritative sibling rule");
  {
    const net = new LoopbackNetwork();
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, timeoutMs: TIMEOUT });
    try {
      const block0 = bytes(100, 41), block1 = bytes(100, 42);
      const id0 = oracle.blockId(a.identity.publicKey, block0), id1 = oracle.blockId(a.identity.publicKey, block1);
      const env = signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 1, blockSize: 100, tailBytes: 100, authTag: authTag(), blockIds: [id0, id1] },
        a.identity.publicKey, a.identity.privateKey,
      );
      const verdicts = (await Promise.all([
        a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([{ blockId: id0, descriptor: env, bytes: block0 }]))),
        a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([{ blockId: id1, descriptor: env, bytes: block1 }]))),
      ])).map((reply) => decodeMask(reply)[0]);
      t.eq(verdicts.filter((v) => v === VERDICT_ACCEPTED).length, 1, "exactly one concurrent sibling is accepted");
      t.eq(verdicts.filter((v) => v === VERDICT_SIBLING).length, 1, "the other sees the atomic in-memory reservation");
      t.eq(b.store.list().length, 1, "only one sibling reaches durable storage");
    } finally { a.close(); b.close(); }
  }

  // Quota reaches the holder as a sibling option, not through the typed StorageConfig —
  // but a seedkernel shell spells the same operator knob INSIDE its boot config, and
  // both drivers appear in one file (holder-guest.test.mjs). Getting it wrong must not
  // be silent: the node would run on the 64 MiB default while the caller believed it
  // had set a budget, so a quota test could "pass" without testing a quota at all.
  t.group("a StorageConfig rejects unknown keys instead of ignoring them");
  {
    const net = new LoopbackNetwork();
    let quotaErr = null, typoErr = null;
    try {
      await createConnectedCohort({ suppressLinkLog: true, count: 1, network: net, sodium, wasm, config: { quota: 500 }, timeoutMs: TIMEOUT });
    } catch (e) { quotaErr = e; }
    t.ok(quotaErr !== null, "config: { quota } is refused — quota is the sibling option (or a shell's boot config)");
    t.ok(quotaErr && /sibling option/.test(quotaErr.message), "the error says where quota actually goes");
    try {
      await createConnectedCohort({ suppressLinkLog: true, count: 1, network: net, sodium, wasm, config: { windowTarget: 1 }, timeoutMs: TIMEOUT });
    } catch (e) { typoErr = e; }
    t.ok(typoErr !== null, "a misspelled knob (windowTarget) is refused, not silently defaulted");
    t.ok(typoErr && /windowTargetBytes/.test(typoErr.message), "the error lists the real key names");
  }

  t.group("a holder spends its quota cumulatively across the batch");
  {
    const net = new LoopbackNetwork();
    // Three unrelated one-block chunks (k=1, m=0), so the sibling rule never fires and
    // this is a pure §14 quota decision. The holder charges what it will commit — the
    // 100-byte block + 164-byte descriptor + 4-byte record frame = 268 each — reading
    // the size from signed geometry, never from the offer. Room for two, not three.
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, quota: 540, config: { newcomerShare: 1 }, timeoutMs: TIMEOUT });
    try {
      const solo = (blockId) => signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: 100, tailBytes: 100, authTag: authTag(), blockIds: [blockId] }, a.identity.publicKey, a.identity.privateKey,
      );
      const offers = [id(30), id(31), id(32)].map((blockId) => ({ blockId, descriptor: solo(blockId) }));
      t.eq(offers[0].descriptor.length, 164, "a one-block descriptor envelope is [pk 32][sig 64][core 68], its group \"cohort\" included");
      const mask = decodeMask(await a.request(b.peerId, typed(MsgType.OFFER, encodeOfferBatch(offers))));
      t.eq(mask[0], VERDICT_ACCEPTED, "first block fits the quota (268 ≤ 540)");
      t.eq(mask[1], VERDICT_ACCEPTED, "second still fits (cumulative 536 ≤ 540)");
      t.eq(mask[2], VERDICT_QUOTA, "third declined — the running budget is spent (§14)");
    } finally { a.close(); b.close(); }
  }

  t.group("a holder commits a batched STORE block-by-block (quota + sibling)");
  {
    const net = new LoopbackNetwork();
    // Room for one 1000-byte block + its 164-byte descriptor, not two.
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, quota: 1500, config: { newcomerShare: 1 }, timeoutMs: TIMEOUT });
    try {
      const b0 = bytes(1000, 1), b1 = bytes(1000, 2);
      const i0 = oracle.blockId(a.identity.publicKey, b0), i1 = oracle.blockId(a.identity.publicKey, b1);
      const solo = (blockId) => signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: 1000, tailBytes: 1000, authTag: authTag(), blockIds: [blockId] }, a.identity.publicKey, a.identity.privateKey,
      );
      const stored = decodeMask(await a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: i0, descriptor: solo(i0), bytes: b0 },
        { blockId: i1, descriptor: solo(i1), bytes: b1 }, // would overrun the 1500-byte budget
      ]))));
      t.eq(stored[0], VERDICT_ACCEPTED, "first block stored");
      t.eq(stored[1], VERDICT_QUOTA, "second rejected — its predecessor in the batch already spent the quota (§14)");
      t.ok(b.store.has(i0) && !b.store.has(i1), "only the first block actually committed to the store");
    } finally { a.close(); b.close(); }
  }

  t.group("an author with no standing fills only its newcomer share, however its blocks arrive (§13.2)");
  {
    const net = new LoopbackNetwork();
    // Each block costs 1168 (1000 + 164 + 4). The default newcomerShare of 0.5 grants a
    // stranger 1500 of the 3000 quota: one block, not two, though the quota has room.
    const [a, b, c] = await createConnectedCohort({ suppressLinkLog: true, count: 3, network: net, sodium, wasm, quota: 3000, timeoutMs: TIMEOUT });
    try {
      const b0 = bytes(1000, 3), b1 = bytes(1000, 4);
      const i0 = oracle.blockId(a.identity.publicKey, b0), i1 = oracle.blockId(a.identity.publicKey, b1);
      const solo = (blockId) => signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: 1000, tailBytes: 1000, authTag: authTag(), blockIds: [blockId] }, a.identity.publicKey, a.identity.privateKey,
      );
      const stored = decodeMask(await a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: i0, descriptor: solo(i0), bytes: b0 },
        { blockId: i1, descriptor: solo(i1), bytes: b1 },
      ]))));
      t.eq(stored[0], VERDICT_ACCEPTED, "the author's first block fits its allowance");
      t.eq(stored[1], VERDICT_ALLOWANCE, "its second is over the newcomer share, and says so");
      const pushed = decodeMask(await c.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: i1, descriptor: solo(i1), bytes: b1 },
      ]))));
      t.eq(pushed[0], VERDICT_NOT_AUTHOR, "a third party cannot push the author's block at all");
      const repair = decodeMask(await c.request(b.peerId, typed(MsgType.REPAIR, encodeRepairReq({
        descriptor: solo(i1), target: i1, hints: [{ peer: a.peerId, blockId: i1 }],
      }))));
      t.eq(repair[0], VERDICT_ALLOWANCE, "and a repair of it is charged to the author too");
      t.ok(b.store.has(i0) && !b.store.has(i1), "only the first block is held");
    } finally { a.close(); b.close(); c.close(); }
  }

  t.group("a STORE that needs room evicts cache, never a commitment (§14)");
  {
    const net = new LoopbackNetwork();
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, quota: 2500, config: { newcomerShare: 1 }, timeoutMs: TIMEOUT });
    try {
      const solo = (blockId) => signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: 1000, tailBytes: 1000, authTag: authTag(), blockIds: [blockId] }, a.identity.publicKey, a.identity.privateKey,
      );
      // One committed and one cached block planted before the holder first builds its
      // index: 2336 of 2500 used, 1168 of it evictable.
      const kept = bytes(1000, 5), cached = bytes(1000, 6), fresh = bytes(1000, 7);
      const iKept = oracle.blockId(a.identity.publicKey, kept), iCached = oracle.blockId(a.identity.publicKey, cached);
      const iFresh = oracle.blockId(a.identity.publicKey, fresh);
      plantBlock(b.fs, toHex(iKept), kept, solo(iKept));
      plantBlock(b.fs, toHex(iCached), cached, solo(iCached), TIER_CACHE);
      t.eq(await b.store.tier(iCached), TIER_CACHE, "the planted copy reads back as cache");
      t.eq(await b.store.tier(iKept), TIER_COMMITTED, "a planted commitment reads back as committed");

      const stored = decodeMask(await a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: iFresh, descriptor: solo(iFresh), bytes: fresh },
      ]))));
      t.eq(stored[0], VERDICT_ACCEPTED, "the new commitment is admitted against the committed tier alone");
      const committed = (await b.client.holdings()).holds.find((h) => h.tier === "committed");
      t.ok(committed.author === a.peerId && committed.group === "cohort" && committed.blocks === 2,
        "a record with no tag is committed, under its descriptor's author and group");
      t.ok(!b.store.has(iCached), "the cached copy was evicted to make room");
      t.ok(b.store.has(iKept) && b.store.has(iFresh), "both commitments are held");
      t.ok(b.store.usedBytes() <= 2500, `the store stays within quota (${b.store.usedBytes()} B)`);
      const again = decodeMask(await a.request(b.peerId, typed(MsgType.OFFER, encodeOfferBatch([
        { blockId: iCached, descriptor: solo(iCached) },
      ]))));
      t.eq(again[0], VERDICT_QUOTA, "with no cache left, a third commitment is refused outright");
    } finally { a.close(); b.close(); }
  }

  // The regression this whole invariant exists for: the descriptor is what binds a
  // block to an author-signed chunk, so without a real one a cohort peer could push
  // arbitrary bytes into a holder's store with only the §14 quota in the way — past
  // the §6 sibling rule and past §4.3 entirely.
  t.group("a holder refuses bytes whose descriptor doesn't verify (§4.3 admission)");
  {
    const net = new LoopbackNetwork();
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, timeoutMs: TIMEOUT });
    try {
      const junk = bytes(100, 8);
      const jid = oracle.blockId(a.identity.publicKey, junk);
      const stored = decodeMask(await a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: jid, descriptor: bytes(136, 1), bytes: junk }, // unsigned garbage in the descriptor slot
      ]))));
      t.eq(stored[0], VERDICT_DESCRIPTOR, "STORE declined — the descriptor carries no valid author signature");
      t.ok(!b.store.has(jid), "nothing committed to the store");

      // Signed, but for a DIFFERENT chunk: the signature verifies and yet this block is
      // not one of its block_ids (§4.3's block_id ∈ block_ids check).
      const other = signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: 100, tailBytes: 100, authTag: authTag(), blockIds: [id(77)] }, a.identity.publicKey, a.identity.privateKey,
      );
      const stored2 = decodeMask(await a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: jid, descriptor: other, bytes: junk },
      ]))));
      t.eq(stored2[0], VERDICT_DESCRIPTOR, "STORE declined — validly signed, but the block is not of that chunk");
      t.ok(!b.store.has(jid), "still nothing committed");

      // Signed, of this chunk, but the bytes disagree with the signed blockSize: the
      // geometry is the descriptor's, so bytes that aren't blockSize long are not the
      // block that was admitted (which is why OFFER carries no size field).
      const wrongSize = signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: 99, tailBytes: 99, authTag: authTag(), blockIds: [jid] }, a.identity.publicKey, a.identity.privateKey,
      );
      const stored3 = decodeMask(await a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: jid, descriptor: wrongSize, bytes: junk }, // 100 bytes vs a signed blockSize of 99
      ]))));
      t.eq(stored3[0], VERDICT_DESCRIPTOR, "STORE declined — the bytes in hand aren't the descriptor's blockSize");
      t.ok(!b.store.has(jid), "still nothing committed");

      // Correctly signed descriptor, correct blockSize, but the BYTES don't hash to the
      // claimed blockId — a content-address mismatch the holder checks before admission (§4.2).
      const goodDesc = signDescriptor(
        sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: 100, tailBytes: 100, authTag: authTag(), blockIds: [jid] }, a.identity.publicKey, a.identity.privateKey,
      );
      const stored4 = decodeMask(await a.request(b.peerId, typed(MsgType.STORE, encodeStoreBatch([
        { blockId: id(99), descriptor: goodDesc, bytes: junk }, // blockId ≠ hash(bytes)
      ]))));
      t.eq(stored4[0], VERDICT_DECLINED, "STORE declined — bytes don't hash to the claimed blockId (§4.2 content-address check)");
      t.ok(!b.store.has(id(99)), "nothing committed to the store");
    } finally { a.close(); b.close(); }
  }

  t.group("a holder serves a batched FETCH, present and absent together");
  {
    const net = new LoopbackNetwork();
    const [a, b] = await createConnectedCohort({ suppressLinkLog: true, count: 2, network: net, sodium, wasm, timeoutMs: TIMEOUT });
    try {
      const held = bytes(777, 4);
      const heldId = oracle.hash(held);
      // Seed the holder directly, bypassing the protocol. FETCH serves bytes and never
      // reads the descriptor, so any non-empty one will do.
      plantBlock(b.fs, toHex(heldId), held, new Uint8Array([1]));
      const absentId = id(99);

      const res = decodeFetchBatchRes(await a.request(b.peerId, typed(MsgType.FETCH, encodeFetchBatchReq([heldId, absentId]))));
      t.eq(res.length, 2, "one entry per requested id");
      t.ok(res[0] && bytesEqual(res[0], held), "the held block comes back in the batch");
      t.eq(res[1], null, "the absent block comes back null — the reader falls to another holder");
      t.ok(toHex(oracle.hash(res[0])) === toHex(heldId), "served bytes are content-addressed to their id (§4.2)");
    } finally { a.close(); b.close(); }
  }
}
