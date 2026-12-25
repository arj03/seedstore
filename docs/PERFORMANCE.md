# seedstore: performance

What the [WASM implementation](ARCHITECTURE.md) measures, and how its transfer engine is
tuned. Spec references (`§n`) point to [SPEC.md](SPEC.md).

- **Loopback, codec and holder figures** are seedstore 0.2.1 on seedkernel v0.5.0, on a
  laptop (AMD Ryzen 7 PRO 7840U, Windows 11, Node 24). Linux is WSL2 on the same machine.
- **WAN figures** are older, from autumn 2026.
- **A PUT rate is on the wire** unless it says otherwise. RS(1,1) stores every byte twice,
  so the file itself moves at half that rate.
- MB is 2²⁰ bytes.

The commands are in [Running the benches](#running-the-benches).

## Transfers

A 50 MB file, RS(1,1) over two holders, 512 KiB blocks, 1 MiB messages and a 24 MB
streaming window. TCP opens 8 connections per holder, the most a holder admits from one
address.

### Over loopback, the CPU is the limit

| MB/s | TCP PUT | TCP GET | QUIC PUT | QUIC GET |
|---|---:|---:|---:|---:|
| Native on every node, Windows | 153–180 | 161–224 | 84–94 | 107–131 |
| Native on every node, Linux | 157–218 | 93–182 | 124–151 | 78–132 |
| Node client, native holders, Windows | 149–153 | 150–165 | 54–57 | 72–85 |

The native rows use 4 QUIC connections per holder, the Node row one.

**TCP is faster here.** It hands the OS whole records and leaves segmentation, acks and
loss recovery to it. QUIC does that work in ngtcp2 in wasm, and seals and masks every
~1.4 KB packet. The native loader sends a run of packets in one call (UDP GSO on Linux,
USO on Windows), and on Linux reads a run back in one call too (GRO).

**On Node, the main thread limits QUIC.** Node has no batched send, so every packet pays
for its own call, ~8 µs each. In a CPU profile from November those calls were most of the
~29% of the main thread spent in `node:dgram`, the largest share of any part.

### Over a WAN, the link is the limit

| MB/s | PUT | GET |
|---|---:|---:|
| **Two remote holders**, Node client, 256 KiB blocks, 512 KiB messages | | |
| TCP, 8 connections per holder | ~12.0 | ~19.3 |
| **One remote and one local holder**, native client | | |
| TCP, 8 connections per holder | 13.2–17.5 | 26–35 |
| QUIC, 4 connections per holder | 15.3–17.2 | 25–37 |
| QUIC, 1 connection per holder | 15.1–16.1 | 31–39 |

The two pairs are different links, and in the second only half of each PUT crosses the
WAN, so compare rows within a pair.

**Against raw TCP**, the first pair runs PUT at 85–90% of the uplink and GET at about two
thirds of the downlink. `iperf3` with the same 16 flows carried ~14 MB/s up and ~29 MB/s
down. It ran at another time and varied, so the percentages are approximate.

**One QUIC connection is enough**, and is the default for `quic://` peers. It runs under
BBR, which does not cut its rate at each loss. Under CUBIC, QUIC's usual default, one
connection measured 0.74x TCP on PUT: a single flow gives up 30% of its rate at a loss
where TCP's eight together give up ~4%.

**Browser to browser**, the `p2p.html` demo reports ~13 MB/s in both directions over
WebRTC.

### Modelled latency

`bench-net.mjs` runs a cohort in one process and delays every message, so one
request/response costs a full RTT. RS(2,2), Node 24; the rates are of the file:

| | PUT | GET |
|---|---:|---:|
| 4 MB, 10 ms RTT, 32 KiB blocks, 256 KiB messages | ~0.22 s (18 MB/s) | ~0.15 s (27 MB/s) |
| the same on a page's crypto (WebCrypto and libsodium) | ~0.28 s (14 MB/s) | ~0.18 s (22 MB/s) |
| 16 MB, 40 ms RTT, the same blocks, 4 MB windows | ~0.82 s (20 MB/s) | ~0.58 s (28 MB/s) |
| 64 MB, 40 ms RTT, 256 KiB blocks, 1 MiB messages | ~1.38 s (47 MB/s) | ~0.75 s (85 MB/s) |

It has no bandwidth limit and no loss, so it cannot show refill or straggler effects. It
does show guest CPU at nearly full value. Use it to price guest CPU, and judge wire
behaviour on a live cohort.

## Block size

Each block costs fixed work on every node, whatever its size: a message through the
transport realm, a hash, a record on the holder, and the guest JavaScript around each.
The largest single cost on a Windows holder is the file write, where a temp-file write
and rename takes ~1 ms.

Native on every node, RS(1,1), TCP, 200 MB (100 MB on the WAN rows), on warmed nodes,
since the first transfer after boot is slower:

| MB/s | 256 KiB blocks, 512 KiB messages | 512 KiB blocks, 1 MiB messages |
|---|---:|---:|
| Windows PUT | 108 | **193** |
| Windows GET | 176 | **207** |
| Linux PUT | 217 | **259** |
| Linux GET | 142 | **161** |
| Lossy WAN PUT (40 ms RTT, 0.5% loss) | 96 | 96 |
| Lossy WAN GET | 66 | **81** |
| Rate-limited WAN PUT (40 ms RTT, 300 Mbit/s) | 31 | 32 |

The WAN rows are `tc netem` on Linux loopback, not a live path.

Bigger blocks spread the fixed work over more bytes, but over a lossy WAN fewer, larger
messages leave connections idle when one stalls: 1 MiB blocks lost ~20% of PUT there. So
512 KiB blocks with 1 MiB messages are the default (`PRODUCTION_BLOCK_SIZE`). A short
chunk shrinks its blocks to fit (§4.1), so small files don't pay for the bigger block.

## The codec

100 MB, RS(10,6), 64 KiB blocks, one thread, Node 24:

| | time | rate | |
|---|---:|---:|---|
| **Write** (seal, hash, encode) | ~0.35 s | ~284 MB/s | |
| &nbsp;&nbsp;↳ AES-256-GCM seal | ~0.09 s | ~1.1 GB/s | |
| &nbsp;&nbsp;↳ RS encode | ~0.07 s | ~1.3 GB/s | |
| &nbsp;&nbsp;↳ SHA-256 block ids | ~0.16 s | ~980 MB/s | hashes all *n* blocks, 1.6× the file |
| **Read**, all data present | ~0.04 s | ~2.7 GB/s | the common path: a join, no RS math |
| **Read**, one block missing | ~0.06 s | ~1.6 GB/s | the common failure (§6, §21) |

RS is a small part of a transfer: a read does none unless a block is missing.

**RS uses SIMD table lookups.** Multiplying by a fixed coefficient splits into two 4-bit
lookups, `c·(x & 0x0F) ⊕ c·(x >> 4)`, and WASM's `i8x16.swizzle` does 16 of them at once.
Output stays in `v128` registers across the *k* inputs, and a scalar tail handles a block
whose size isn't a multiple of 16. That is ~3.4× a scalar loop over a 256×256 multiply
table, itself ~26× an exp/log multiply.

**The seal and the hash are the platform's**, on the CPU's AES and SHA instructions:
OpenSSL on Node, Go on native. A page seals with WebCrypto and hashes with libsodium.
SHA-256 is ~5× faster than SHA-3 and adds no code, since the host already has it (§16).

**A tree hash's interior nodes would not work as block ids.** A holder re-verifies
`hash(bytes) == id` with no context (§4.2), and BLAKE3's chaining values, say, depend on
position. Using them would need the Merkle paths the spec avoids (§8).

## Holder ingest

`bench-holder.mjs` measures what a holder spends per STORE'd block, each holder in its
own process and reached over loopback TCP. 16 MB, RS(1,1), 256 KiB blocks, Node 24:

| | |
|---|---:|
| Per block, on disk | ~3.0 ms (~84 MB/s) |
| Per block, in-RAM fs | ~1.6 ms |
| of which hash and signature check | ~0.27 ms |
| PUT, on disk | ~0.27 s (~58 MB/s of file) |

The rest of a block's time is seam crossings, QuickJS and a wait: each STORE batch awaits
a score from the reputation module's worker, and the timer runs through it. So the
per-block rate understates what a holder can take. Two holders together took ~117 MB/s
over the whole PUT.

A holder verifies each descriptor once: it keeps the envelopes that verified at OFFER and
compares the STORE's bytes against them, which saves ~5–8% of its CPU.

## How the transfer engine is tuned

**Per-lane refill.** What matters is how the window's slots refill, not how wide it is.
Each slot is its own lane over a shared cursor (`runStoreBatches`), so one slow holder
does not idle the others. That measured **+22%** over lock-step rounds on the same
holders. FETCH refills the same way: each reply is verified as it lands, and its lane
takes the next request at once.

**Pipelined windows.** A streamed PUT places one window while the next encodes and sends
its OFFERs, and the index places alongside the last window. A streamed GET fetches the
next window while the current one is decrypted and handed back. Otherwise the wire would
sit idle at every window boundary.

**One host-call ledger.** The two windows in flight share the realm's host-call budget
through one ledger (`hostBudget`), with two FIFO classes. Foreground calls (crypto,
codec, OFFER, HAVE) go before bulk calls (STORE, FETCH), and bulk always leaves room for
the largest call, so the next window's encode never waits behind the last window's
STOREs. Holder work stays off the ledger, so two nodes storing to each other can't
deadlock. A frame is built only once its call is admitted, so a waiting lane holds no
copy of its blocks.

**Holder admission.** A holder admits only so many request bytes from one source at once
(~10 MiB at defaults) and answers the rest empty, while the ledger alone would let ~15 MiB
out. So STORE lanes start round-robin across peers, and a lane whose request comes back
empty hands it to that peer's other lanes and retires.

**Memory.** Two windows in flight cost memory, so the default window is a sixth of
`realmMemoryBytes`. A 64 MiB realm peaks at ~56 MiB during a PUT on a slow link.

## The guest deadline

seedkernel gives each guest invocation 5 s (`DEFAULT_GUEST_DEADLINE_MS`), covering guest
execution and the wall-clock time of every handoff. A window's calls run under the
invocation that fed it, so its encode and placement must finish within the deadline.
Running over fails the whole PUT with
`guest: handoff deadline exhausted before host.call`.

This is not the request timeout: raise `guestDeadlineMs` (`--guest-deadline` in p2p-cli),
not `--timeout`. The window size comes from `realmMemoryBytes`, not from the deadline, so
a wider window or a slower link needs a higher deadline to match.

The two do meet: each request is a call into the transport, which runs under the node's
deadline too, so a `--timeout` above `--guest-deadline` has no effect.

Raise it before any throughput A/B test too. Otherwise the deadline kills the slow runs,
and the arm that loses its slow runs looks faster.

## Running the benches

From `WASM/`, after `npm run build`:

```sh
node tests/bench.mjs                                  # the codec
node tests/bench-holder.mjs 16 256 1 1 disk           # holder ingest; leave off `disk` for the in-RAM fs
node tests/bench-net.mjs 10 4 32 256 48 32            # modelled latency: 4 MB at 10 ms
node tests/bench-net.mjs 40 16 32 256 48 32 4         #   16 MB at 40 ms
node tests/bench-net.mjs 40 64 256 1024 48 32         #   64 MB at 40 ms; leave off the 32 to sweep the window
```

**Native on every node.** `run.sh` starts fresh holders and a fresh client for every run,
and drives the client over its control socket with a small Go program (`go build` in
`scripts/bench-native/ctl/`, once). Its header lists the options. `SIZE`, `BLOCK` and
`BATCH` set the geometry, and `WAN_TCP` or `WAN_QUIC` names a remote holder:

```sh
SEEDKERNEL=../../seedkernel/native/seedkernel.exe QUIC_CONNS=4 bash scripts/bench-native/run.sh
```

**A Node client.** Start two holders as in the [README](../README.md#running-nodes), each
with a `quota` and with the client's key in its group (`p2p-cli.mjs` prints the key), then:

```sh
node scripts/p2p-cli.mjs --size 50 --gets 2 --timeout 30000 --guest-deadline 60000 \
     --peers "<key A>.<contact A>@tcp://<host A>:<port>,<key B>.<contact B>@tcp://<host B>:<port>"
```

For QUIC, name each holder's QUIC listener by IP address: `@quic://<ip>:<port>`.

A laptop's clock can change speed between runs. Run `bench.mjs` before and after, and
compare only runs where it reads the same.
