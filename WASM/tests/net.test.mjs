// Networking + filesystem integration (SPEC §16, §12). Exercises both the
// chunked loopback byte-stream model and the real socket fabric:
//   - guest-owned stream framing reassembles split physical deliveries
//   - FsBlobView reads the durable store layout back, across reopen
//   - a full cohort over real TCP sockets, blocks landing on holders' disks
//   - a browser-like node reaching a server node over a real WebSocket
//
// The transport's own behaviour (the RFC 6455 codec, AKE, the contact gate) is
// seedkernel's and is tested there; what is covered here is the seam this host
// presents to it — which listener label and dial scheme our fabric hands out, and
// that a gate rotated through the local-service door reaches the guest.

import { mkdtempSync, rmSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  createConnectedCohort, loadSodium, loadWasmBytes, LoopbackNetwork, bootStorageNode, inProcessStandUp, inProcessHost,
  generateKeyPair,
} from "../build/host/node.js";
import { StorageNode, netAddr, netReady, netSecret } from "../build/host/storage-node.js";
import { nodeChannels } from "seedkernel-wasm/shell-node";
import { FsBlobView } from "../build/host/store-view.js";
import { NodeFs, nodeRawFiles } from "seedkernel-wasm/fs-node";
import { scopedFs } from "seedkernel-wasm/shell-core";
import {
  MsgType, encodeHaveReq, decodeMask, encodeStoreBatch, encodeFetchBatchReq, decodeFetchBatchRes,
  VERDICT_ACCEPTED, VERDICT_DECLINED,
} from "../build/host/protocol.js";
import { signDescriptor } from "../build/host/descriptor.js";
import { toHex, fromHex, bytesEqual } from "../build/host/util.js";
import { joinGroup, oracle, plantBlock } from "./helpers.mjs";
import { STORE_INDEX, encodeStoreIndex, decodeStoreIndex } from "../build/host/store-record.js";
import { bootNode } from "../scripts/boot-node.mjs";
import { loadCrypto } from "seedkernel-wasm";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function typed(type, data) {
  const out = new Uint8Array(1 + data.length);
  out[0] = type; out.set(data, 1);
  return out;
}

function file(n, seed = 1) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i++) out[i] = (i * 31 + seed * 7) & 255;
  return out;
}

// Stand up `count` storage nodes on real TCP loopback sockets, each with its own
// on-disk store directory, fully connected (StorageNode.connect wires the
// addresses + dials; the transport's own router collapses the simultaneous dials).
async function tcpCohort({ count, sodium, wasm, config, baseDir }) {
  const dirs = [];
  const nodes = [];
  for (let i = 0; i < count; i++) {
    const dir = join(baseDir, `n${i}`);
    dirs.push(dir);
    // The socket seam is a real node:net factory; the node binds an ephemeral port.
    // The node's host keeps its store on disk under `dir`; its store view reads that same
    // fs, so what the confined guest holder writes via `fs` lands on disk and node.store
    // reflects it (the view must read the fs the guest serves).
    nodes.push(await bootStorageNode((cfg) => inProcessHost(nodeRawFiles).standUp(cfg), {
      sodium, ...wasm, identity: generateKeyPair(sodium), config, timeoutMs: 3000, dir,
      suppressLinkLog: true, channels: nodeChannels(),
      listen: [{ label: "tcp", host: "127.0.0.1", port: 0 }],
    }));
  }
  for (let i = 0; i < count; i++) for (let j = i + 1; j < count; j++) await StorageNode.connect(nodes[i], nodes[j]);
  await joinGroup(nodes);
  await sleep(100); // let inbound links finish promoting
  return { nodes, dirs };
}

export async function run(t) {
  const sodium = await loadSodium();
  const wasm = await loadWasmBytes();

  t.group("PUT → GET over a guest-framed loopback byte stream");
  {
    const net = new LoopbackNetwork(0, 4096);
    const nodes = await createConnectedCohort({
      suppressLinkLog: true, count: 6, network: net, sodium, wasm,
      config: { k: 2, m: 2, blockSize: 32 * 1024, maxMessageBytes: 256 * 1024 },
      timeoutMs: 3000,
    });
    try {
      const data = file(160 * 1024, 29);
      const put = await nodes[0].put(data);
      const got = await nodes[0].get(put.root, put.key);
      t.ok(bytesEqual(got, data), "split physical deliveries reassemble into complete logical records");
    } finally {
      nodes.forEach((node) => node.close());
      net.close();
    }
  }

  // Each request is a call into the transport's realm, so a deadline raised for the storage
  // load alone would leave every request at the host's default.
  t.group("the guest deadline reaches the node, and so the transport");
  {
    const net = new LoopbackNetwork();
    let node;
    const S = await bootStorageNode((cfg) => { node = cfg; return inProcessStandUp(cfg); }, {
      sodium, ...wasm, identity: generateKeyPair(sodium), guestDeadlineMs: 60_000,
      suppressLinkLog: true, channels: net.view("S"),
    });
    t.eq(node.guestDeadlineMs, 60_000, "the host stands the node up under it");
    S.close(); net.close();
  }

  // The dial scheme picks the DIALER's codec and the listener label picks the
  // acceptor's, so a `ws://` dial into the fabric's ws port is the pairing that makes
  // both ends agree — and it runs the guest's RFC 6455 codec over an in-process pair,
  // chunked, with no real socket underneath.
  t.group("guest ws framing over the loopback fabric's ws listener");
  {
    const net = new LoopbackNetwork(0, 4096);
    const idS = generateKeyPair(sodium), idB = generateKeyPair(sodium);
    const S = await bootStorageNode(inProcessStandUp, {
      sodium, ...wasm, identity: idS, timeoutMs: 3000,
      suppressLinkLog: true, channels: net.view(toHex(idS.publicKey)),
      listen: [{ label: "ws", host: "127.0.0.1", port: 0 }],
    });
    const B = await bootStorageNode(inProcessStandUp, {
      sodium, ...wasm, identity: idB, timeoutMs: 3000,
      suppressLinkLog: true, channels: net.view(toHex(idB.publicKey)),
    });
    await joinGroup([S, B]);
    try {
      t.eq(net.view("nobody").connect("wss://127.0.0.1:1"), null,
        "wss is not a route this fabric has — no TLS under an in-process pair");

      await netAddr(B.shell, S.peerId, `ws://127.0.0.1:${S.net.portOf("ws")}`, await netSecret(S.shell));
      await netReady(B.shell, 5000);
      t.ok((await B.linkedPeers()).includes(S.peerId),
        "a ws:// dial into the fabric's ws listener authenticates");

      const bytes = file(8192, 33);
      const bid = oracle.blockId(idB.publicKey, bytes);
      const desc = signDescriptor(sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: bytes.length, tailBytes: bytes.length, authTag: new Uint8Array(16), blockIds: [bid] }, idB.publicKey, idB.privateKey);
      const stored = decodeMask(await B.request(S.peerId, typed(MsgType.STORE, encodeStoreBatch([{ blockId: bid, descriptor: desc, bytes }]))));
      t.eq(stored[0], VERDICT_ACCEPTED, "STORE lands through the ws codec");
      const back = decodeFetchBatchRes(await B.request(S.peerId, typed(MsgType.FETCH, encodeFetchBatchReq([bid]))))[0];
      t.ok(back && bytesEqual(back, bytes), "FETCH returns the bytes — ws frames reassembled from 4 KiB slices");
    } finally {
      S.close(); B.close(); net.close();
    }
  }

  // ── FsBlobView ─────────────────────────────────────────────────────────────
  // A pure READ view of the durable store layout (§12) — the write half
  // (admission, quota, the writes) belongs to the confined guest holder alone
  // (protocol.test.mjs drives it over the real wire). This writes the layout
  // the way the guest does, through `fs`, and checks the view reads it back.
  t.group("FsBlobView: reading back the durable store.local layout (§12)");
  {
    const dir = mkdtempSync(join(tmpdir(), "seedstore-fs-"));
    try {
      const fs = new NodeFs(dir);
      const view = new FsBlobView(fs);
      const bytes = file(64, 2);
      const id = oracle.hash(bytes);
      const desc = new Uint8Array([9, 8, 7, 6]);

      t.ok(!view.has(id), "absent before anything is written");
      t.eq(view.usedBytes(), 0, "used starts at zero");

      plantBlock(fs, toHex(id), bytes, desc);
      t.ok(view.has(id), "present once the block is on the backend");
      const got = await view.get(id);
      t.ok(got && bytesEqual(got.bytes, bytes), "get returns the bytes");
      t.ok(got && bytesEqual(got.descriptor, desc), "descriptor read back from the record");
      const rec1 = 4 + desc.length + bytes.length;
      t.eq(view.usedBytes(), rec1, "used counts the whole record — what the holder charges (§14)");
      t.eq(view.list().length, 1, "list sees the one block");

      // The view holds no index of its own, so it sees writes it did not make —
      // which is the point: on a live node the guest is the one writing.
      const bytes2 = file(32, 5);
      const id2 = oracle.hash(bytes2);
      const desc2 = new Uint8Array([5, 4]);
      plantBlock(fs, toHex(id2), bytes2, desc2);
      t.eq(view.list().length, 2, "a write made behind the view's back still shows up");

      // Durability: a fresh view over the same directory sees the same blocks.
      const reopened = new FsBlobView(new NodeFs(dir));
      t.ok(reopened.has(id), "reopened view still has the block");
      t.eq(reopened.usedBytes(), rec1 + 4 + desc2.length + bytes2.length, "reopened used is correct (both records)");
      t.ok(bytesEqual((await reopened.get(id)).bytes, bytes), "reopened get returns the bytes");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // ── the holder's saved index ───────────────────────────────────────────────
  t.group("a holder restarts from its saved index, and the listing still decides what is held (§12)");
  {
    const rows = [["aa".repeat(32), { size: 10, author: "01".repeat(32), group: "cohort" }],
      ["bb".repeat(32), { size: 20, author: "02".repeat(32), group: "friends" }]];
    const back = decodeStoreIndex(encodeStoreIndex(rows));
    t.ok(back && back.size === 2 && back.get("bb".repeat(32)).size === 20 && back.get("bb".repeat(32)).group === "friends"
      && back.get("aa".repeat(32)).author === "01".repeat(32), "the index round-trips");
    t.eq(decodeStoreIndex(encodeStoreIndex(rows).subarray(0, 50)), null, "a torn index reads as none");

    const dir = mkdtempSync(join(tmpdir(), "seedstore-idx-"));
    const identity = generateKeyPair(sodium), author = generateKeyPair(sodium);
    const shellCrypto = await loadCrypto();
    const boot = () => bootNode({ identity, sodium: shellCrypto, dir, channels: nodeChannels(), config: { k: 1, m: 1, blockSize: 1024 }, quota: 1 << 30 });
    const held = async () => {
      const { node } = await boot();
      try {
        const h = await node.client.holdings();
        return { blocks: h.holds.reduce((a, r) => a + r.blocks, 0), used: h.used, view: node.store.usedBytes(), fs: node.fs };
      } finally { node.close(); }
    };
    try {
      const { node } = await boot();
      const fs = scopedFs(new NodeFs(dir), node.appScope);
      node.close();
      const plant = () => {
        const bytes = sodium.randombytes_buf(1024), id = oracle.blockId(author.publicKey, bytes);
        plantBlock(fs, toHex(id), bytes, signDescriptor(sodium, { group: "cohort", level: 0, k: 1, m: 1, blockSize: 1024,
          tailBytes: 1024, authTag: new Uint8Array(16), blockIds: [id, id] }, author.publicKey, author.privateKey));
        return toHex(id);
      };
      const ids = [];
      for (let i = 0; i < 300; i++) ids.push(plant());
      let h = await held();
      t.eq(h.blocks, 300, "a first boot reads every record");
      t.ok(decodeStoreIndex(fs.get(STORE_INDEX))?.size === 300, "and saves the index it built");
      t.eq(h.used, h.view, "charging what the records hold");

      for (const hex of ids.slice(0, 5)) fs.delete(hex + ".rec");
      for (let i = 0; i < 3; i++) plant();
      h = await held();
      t.eq(h.blocks, 298, "a restart drops records gone since the save and reads the ones added");
      t.eq(h.used, h.view, "and still charges exactly what is on disk");

      fs.put(STORE_INDEX, new Uint8Array([1, 2, 3]));
      h = await held();
      t.eq(h.blocks, 298, "a torn index falls back to reading the records");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // ── full cohort over real TCP, blocks on disk ──────────────────────────────
  t.group("PUT → GET across a cohort over real TCP, blocks persisted to disk");
  {
    const baseDir = mkdtempSync(join(tmpdir(), "seedstore-tcp-"));
    const { nodes } = await tcpCohort({
      count: 6, sodium, wasm, config: { k: 2, m: 2, blockSize: 1024 }, baseDir,
    });
    try {
      const owner = nodes[0];
      const data = file(3200); // 4 blocks → 2 RS chunks
      const put = await owner.put(data);
      t.eq(put.chunkCount, 2, "3200 bytes / (k=2 × 1024) → 2 chunks");

      const got = await owner.get(put.root, put.key);
      t.ok(bytesEqual(got, data), "GET reconstructs the file over the wire");

      const holders = [];
      for (const n of nodes) { if (n !== owner && n.store.list().length > 0) holders.push(n); }
      t.ok(holders.length >= 4, "blocks placed across several distinct peers");
      t.eq(owner.store.list().length, 0, "owner holds no blocks");

      t.ok(holders[0].store.list().length > 0, "a holder kept at least one block");
      // Frames are the transport's, and the host holds only sockets, so what proves this
      // ran over real sockets rather than in-process is the transport's own authenticated
      // set, which only a completed AKE over a live channel fills.
      const linked = await Promise.all(nodes.map((n) => n.linkedPeers()));
      t.ok(linked.some((peers) => peers.length > 0), "links authenticated over real sockets");
    } finally {
      nodes.forEach((n) => n.close());
      rmSync(baseDir, { recursive: true, force: true });
    }
  }

  // ── disk persistence of a holder, isolated and explicit ────────────────────
  t.group("a holder's blocks survive a store reopen (real files on disk)");
  {
    const baseDir = mkdtempSync(join(tmpdir(), "seedstore-persist-"));
    const { nodes, dirs } = await tcpCohort({
      count: 6, sodium, wasm, config: { k: 2, m: 2, blockSize: 1024 }, baseDir,
    });
    try {
      const owner = nodes[0];
      const put = await owner.put(file(4096, 7));
      t.ok(put.chunkCount >= 1, "file placed");

      // Find a holder index with blocks and reopen *its* directory cold.
      let holderIdx = -1;
      for (let i = 1; i < nodes.length; i++) if (nodes[i].store.list().length > 0) { holderIdx = i; break; }
      t.ok(holderIdx > 0, "located a holder with blocks");
      const idsBefore = nodes[holderIdx].store.list().map(toHex).sort();
      // Cold reopen enters through the app's fs scope, exactly as the live node does
      // (seedkernel §12.2): the holder's keys are `appScope + <hex>.rec` on the raw
      // backend, so a view over the unwrapped NodeFs would list nothing.
      const cold = new FsBlobView(scopedFs(new NodeFs(dirs[holderIdx]), nodes[holderIdx].appScope));
      const idsAfter = cold.list().map(toHex).sort();
      t.eq(idsAfter.join(","), idsBefore.join(","), "cold reopen sees exactly the same block ids");
      const onDisk = readdirSync(dirs[holderIdx]).filter((f) => f.endsWith(".rec"));
      t.eq(onDisk.length, idsBefore.length, "one .rec file per held block on disk");
    } finally {
      nodes.forEach((n) => n.close());
      rmSync(baseDir, { recursive: true, force: true });
    }
  }

  // ── browser ↔ node over a real WebSocket ───────────────────────────────────
  t.group("control plane round-trips over a real WebSocket (browser ↔ node, §16)");
  {
    const idS = generateKeyPair(sodium), idB = generateKeyPair(sodium);
    // S gates its listener; B is a dialer only, so it has no inbound secret of its own —
    // it carries S's on the address it dials.
    const secretS = sodium.randombytes_buf(32);
    const S = await bootStorageNode(inProcessStandUp, {
      sodium, ...wasm, identity: idS, timeoutMs: 3000,
      suppressLinkLog: true, channels: nodeChannels(),
      listen: [{ label: "tcp", host: "127.0.0.1", port: 0 }, { label: "ws", host: "127.0.0.1", port: 0 }],
      contactSecret: secretS,
    });
    const B = await bootStorageNode(inProcessStandUp, {
      sodium, ...wasm, identity: idB, timeoutMs: 3000,
      suppressLinkLog: true, channels: nodeChannels(),
    });
    await joinGroup([S, B]);
    await netAddr(B.shell, S.peerId, `ws://127.0.0.1:${S.net.portOf("ws")}`, secretS);
    await netReady(B.shell, 8000);
    await sleep(50);

    try {
      const bytes = file(64, 21);
      const bid = oracle.blockId(idB.publicKey, bytes);

      const have0 = await B.request(S.peerId, typed(MsgType.HAVE, encodeHaveReq([bid])));
      t.eq(decodeMask(have0)[0], VERDICT_DECLINED, "HAVE → false before the block exists (over ws)");

      // The block travels with its author-signed chunk descriptor (§4.3) — the holder
      // verifies it before admitting, here as on any other transport. Both nodes load the
      // same bundle, so they share one signing scope (author).
      const desc = signDescriptor(sodium, { group: "cohort", level: 0, k: 1, m: 0, blockSize: bytes.length, tailBytes: bytes.length, authTag: new Uint8Array(16), blockIds: [bid] }, idB.publicKey, idB.privateKey);

      const stored = decodeMask(await B.request(S.peerId, typed(MsgType.STORE, encodeStoreBatch([{ blockId: bid, descriptor: desc, bytes }]))));
      t.eq(stored[0], VERDICT_ACCEPTED, "STORE acknowledged over ws");
      t.ok(S.store.has(bid), "server now holds the block");

      const have1 = await B.request(S.peerId, typed(MsgType.HAVE, encodeHaveReq([bid])));
      t.eq(decodeMask(have1)[0], VERDICT_ACCEPTED, "HAVE → true after STORE (over ws)");

      const fetched = await B.request(S.peerId, typed(MsgType.FETCH, encodeFetchBatchReq([bid])));
      const back = decodeFetchBatchRes(fetched)[0];
      t.ok(back && bytesEqual(back, bytes), "FETCH returns the bytes over ws");
      t.ok((await S.linkedPeers()).length > 0, "the server holds an authenticated link over the websocket");

      // A gate is only rotated if BOTH halves moved, and only links opened after the
      // rotation see it — the one already authenticated above must survive untouched.
      const secret2 = sodium.randombytes_buf(32);
      await S.setContactSecret(secret2);
      t.ok((await S.linkedPeers()).length > 0,
        "rotating the guest-owned contact gate preserves an existing link");

      // A fresh dialer per attempt: the gate is read at the handshake, so what it
      // answers can only be seen by a link that has not been made yet.
      const dialsWith = async (secret, deadlineMs) => {
        const n = await bootStorageNode(inProcessStandUp, {
          sodium, ...wasm, identity: generateKeyPair(sodium), timeoutMs: 3000,
          suppressLinkLog: true, channels: nodeChannels(),
        });
        try {
          await netAddr(n.shell, S.peerId, `ws://127.0.0.1:${S.net.portOf("ws")}`, secret);
          await netReady(n.shell, deadlineMs);
          return (await n.linkedPeers()).includes(S.peerId);
        } finally { n.close(); }
      };
      t.ok(!(await dialsWith(secretS, 1500)), "the retired secret no longer opens the door");
      t.ok(await dialsWith(secret2, 8000), "the rotated secret does");
    } finally {
      S.close(); B.close();
    }
  }
}
