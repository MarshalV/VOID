> **In development.** This tree is moving, and there is no stable version. A build from one day does not promise to open a vault or finish a handshake with a build from another. Install the desktop and the node from the same tree.
>
> The cryptography has not been reviewed outside this project. Do not use VOID where a failure would put someone in danger.

<div align="center">

<img src="static/Image_programm.png" alt="VOID Logo" width="160" />

# VOID — P2P Messenger

**A decentralized, end-to-end encrypted messenger.**
This repository is not only an app: it holds the `/void/…` protocol family and a desktop client on top of it.
No sign-up, no cloud account. Chat content is readable only by the peers in the conversation.
Discovery and NAT traversal go through public bootstrap/relay nodes — not a chat server, and not an anonymizer.

<p>
  <img alt="Rust"         src="https://img.shields.io/badge/Rust-2021-CE422B?logo=rust&logoColor=white">
  <img alt="libp2p"       src="https://img.shields.io/badge/libp2p-0.56-4E8EE9?logo=ipfs&logoColor=white">
  <img alt="Tauri"        src="https://img.shields.io/badge/UI-Tauri%202-FFC131?logo=tauri&logoColor=black">
  <img alt="E2EE"         src="https://img.shields.io/badge/E2EE-Double%20Ratchet-16a34a">
  <img alt="Platform"     src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux%20%7C%20macOS-blue">
  <img alt="Status"       src="https://img.shields.io/badge/status-alpha-orange">
</p>

<img src="static/preview_1.png" alt="VOID Preview" width="85%" />

</div>

---

## What this is

**VOID** (Verified Open Independent Dispatcher) is an open delivery protocol and a Rust P2P app on top of it. Both layers live in this repository. The wire rules are the crates under `protocol/` and the catalog in [`spec/`](spec/README.md). `void-protocol` re-exports them for this release. Known-answer vectors are in [`spec/vectors/`](spec/vectors/README.md). The harness in [`protocol-conformance/`](protocol-conformance) runs two sessions and a dispatcher mailbox without a window. The app is the desktop that runs those rules for a person. Live chat goes **peer to peer** over `libp2p`: directly on LAN, or through a **Circuit Relay Hop** on a bootstrap node when both sides are behind NAT. Text, voice, and files are encrypted with **Double Ratchet**. Identity is a `PeerId` from the local vault — no phone number, no email.

A bootstrap node is needed to **find** a peer, **reserve a Hop**, and **store offline envelopes**. It does not decrypt messages, but it **sees metadata**: IP, PeerId, who builds a circuit with whom, and for whom offline mail sits, when, and how large it is. Details: [Privacy and threat model](#privacy-and-threat-model).

The main desktop is **Tauri 2** (`frontend/` + `src-tauri/`). Optionally a native **egui** UI (`cargo run --release --features egui-ui`).

---

## Features

- **P2P chat** — `/void/chat/1.0.0` (request-response). Payload is E2EE (`V1Packet::Encrypted`), optionally wrapped in onion (`VOID_ONION_v2`, or v1 if a hop has no descriptor).
- **E2EE** — **Noise** on the transport, then `Hello` (X25519 + Ed25519 signature bound to `PeerId`, freshness `ts`/`nonce`), then **Double Ratchet** with a DH step on every speaker change; the header and both PeerIds go into AAD.
- **1-to-1 and groups** — invite `void://group/…`. Group text is OpenMLS when every member has announced Hello bit `8`; otherwise the same pairwise fan-out as before. Voice and files stay per member.
- **Voice** — record, preview, in-chat player. A message stops at 60 seconds. On the wire it is IMA ADPCM (`VVAD`); the recipient stores a normal WAV. Auto-accept, no “accept file” banner.
- **Files** — up to 512 MB, including empty (0-byte) files. A file is deflate (`VZDF`) on the wire when that copy is shorter; pictures, video, and archives stay as they are. The recipient writes the original bytes. Chunks (`VfC1`) and offer/accept (`VfP1`) go in E2EE `/void/chat`. `/void/file/1.0.0` is a fallback channel when the peer already has a live TCP connection.
- **Offline mail** — store-and-forward on bootstrap. When `2+` live nodes advertise fresh v2 onion descriptors, envelopes that fit a 64 KiB cell (including text and `11 KiB` offline voice/file chunks with ML-KEM-768) go over 2+/3-hop `mailbox onion` (`OfflineMailboxStore`, `MailboxChallengeRequest`, signed `OfflineMailboxQuery`) so the storage node does not see the client IP. On a 1-node network (or for oversized blobs) with a live queue grant, `QueueStore` (14 days, 64 KiB bucket) is used; without a grant, direct `OfflineMailboxStore` on the recipient PeerId (7 days). Envelope v3 is signed with the sender’s libp2p key; sender and type sit inside `ct`. The queue log is a short id and the bucket, not the recipient.
- **Own DHT** — Kademlia `/void/kad/1.0.0`, not IPFS. Chat text is not written to the DHT.
- **NAT** — working path: **Relay v2 Hop** (`listen_on(…/p2p-circuit)` → `ReservationReqAccepted`). DCUtR / AutoNAT / UPnP are **off** (enable with `VOID_ENABLE_NAT=1`: a second dial to the node tears down TCP).
- **Client transport** — listen on **TCP :50001** only. One TCP to bootstrap; `/p2p/` is stripped on dial; the real PeerId is written to the vault after Identify. The client does not open QUIC to the node.
- **LAN** — mDNS (disable with `VOID_DISABLE_MDNS`).
- **Single process** — `void.instance.lock` + TCP port `50001`; in Tauri a second launch (shortcut while the window is in the tray) raises the running window (`tauri-plugin-single-instance`) instead of a second copy.
- **Vault** — nickname, keys, contacts, groups in `vault.bin`; master key in `void.key`. Journal — `chat_journal.bin`, undelivered — `outbox.bin`.
- **Delivery** — ○ / ✓ / ✓✓; read receipt when the chat is open.
- **Beacon** — closing the window hides to tray; the process stays up. UI header uses `Image_programm.png`.
- **Onion** — `VOID_ONION_v2` when every hop has a fresh descriptor, otherwise `VOID_ONION_v1`. 1 live node → 1 hop, 2 → both, 3+ → up to three. The live path is shown in settings. A v2 exit does not see the sender of Hello or Encrypted. A mailbox cell has no sender field; the reply address is inside the seal so the exit can return the handoff Ack. One node or two hops still link the path — see [onion](#onion-void_onion_v2).

---

## Architecture

### Application layers

```
┌─────────────────────────────────────────────────────────────┐
│  frontend/          HTML / CSS / JS (webview)               │
│  events: void://snapshot (~120 ms), void://message, …       │
└────────────────────────────┬────────────────────────────────┘
                             │ Tauri commands
┌────────────────────────────▼────────────────────────────────┐
│  src-tauri/         window, tray, emit to JS                │
└────────────────────────────┬────────────────────────────────┘
                             │ VoidRuntime
┌────────────────────────────▼────────────────────────────────┐
│  src/bridge.rs      vault, journal, outbox, SnapshotDto     │
│                     UICommand ──►  NetworkEvent ◄── swarm   │
└────────────────────────────┬────────────────────────────────┘
                             │
┌────────────────────────────▼────────────────────────────────┐
│  src/network.rs     libp2p Swarm (ChatBehaviour)            │
└────────────────────────────┬────────────────────────────────┘
                             │ void-protocol (re-export)
┌────────────────────────────▼────────────────────────────────┐
│  protocol/void-frames · void-session · void-envelope        │
│  protocol/void-onion  · void-kad-rules · void-mls           │
└─────────────────────────────────────────────────────────────┘
```

`p2p-messenger` depends on `void-frames`, `void-session`, `void-envelope`, `void-onion`, `void-kad-rules`, and the `void-protocol` facade (which also re-exports `void-mls`). Call sites use `void_protocol::…`. A node links `void-frames`, `void-envelope`, `void-onion`, and `void-kad-rules`, plus its own swarm. `void-onion` has no libp2p dependency and does not enable `kad`. Its `PeerId` is the multihash bytes; the facade turns that into `libp2p::PeerId`. Session, envelope, and frames use `libp2p-identity` for the Ed25519 bind, which is the same `PeerId` type the client already passes. `void-kad-rules` checks a DHT value and does not open a swarm. The Kademlia `RecordStore` stays on the facade because it needs the `kad` feature.

| Module | Role |
|--------|------|
| `src/network.rs` | Swarm, dial bootstrap, Hop, RR chat, mailbox, gossip |
| `src/bridge.rs` | Headless runtime for Tauri: snapshot push, not poll |
| `src/app.rs` / `src/ui.rs` / `src/tray_bg.rs` | Optional `egui` desktop UI and system tray |
| `src/chat_store.rs` / `src/outbox.rs` / `src/shared_chat.rs` | Encrypted chat journal, retry outbox, shared chat model |
| `src/group_mls.rs` | Client-side OpenMLS group state integration |
| `protocol/void-frames` | `V1Packet` (`Hello`, `Encrypted`, mailbox, onion, MLS, …), field limits, JSON and CBOR encode/decode |
| `protocol/void-session` | Hello bind, `SecureSession` (DH step, header and PeerId in AAD, header encryption, ML-KEM-768), group roster |
| `protocol/void-onion` | Onion v2 when every hop has a descriptor, otherwise v1. Builds without `kad` |
| `protocol/void-envelope` | A new envelope is sealed to a sealable prekey (X3DH OPK, ML-KEM-768 hybrid, or signed prekey). Without one it is not created, and the letter stays in `outbox.bin`. The X25519 key derived from the recipient PeerId still opens old letters |
| `protocol/void-kad-rules` | `dht_record_allowed` / `dht_put_allowed`: signed unexpired prekey on `put`, legacy v3 mailbox/OPK shape recognition |
| `protocol/void-mls` | OpenMLS 0.9 group messaging (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`) |
| `protocol/` (`void-protocol`) | Thin re-export of all six crates above, plus `VoidKadStore` (`protocol/src/kad_store.rs`) and vector tests |
| `src/relay_mailbox.rs` | Local mailbox for LAN without bootstrap: the client stores neighbours’ mail and serves it to the owner on Query. This copy keeps 256 mailboxes; the node and the harness keep 4096 |
| `src/hello_replay.rs` | Cache of accepted `Hello` ephemeral keys (256 per peer). A `Hello` with `ts == 0` does not reset a live session |
| `src/vault.rs` / `paths.rs` / `logging.rs` | Vault, data directory, instance lock, rotating file logger (`void-client.log`) |
| `src/bootstrap.rs` / `src/rr_codec.rs` | Seed merge (vault, env, HTTP, built-in list) and request-response codec |
| `src/file_transfer.rs` / `src/voice.rs` / `src/wire_compress.rs` / `src/offline_attach.rs` / `src/metadata_strip.rs` / `src/offline_publish.rs` | Files, voice, `VVAD`/`VZDF` wire compression, offline attachment chunking, file metadata stripping, offline publish |
| [`spec/`](spec/README.md) | Wire catalog for a second implementation (Russian). Not linked into the desktop |
| [`spec/vectors/`](spec/vectors/README.md) | Known-answer JSON. `cargo test -p void-protocol --lib vectors` checks the files in git |
| [`protocol-conformance/`](protocol-conformance) | Two `SecureSession`s and an in-memory dispatcher mailbox. No Tauri, no egui, no vault |

The UI does **not** poll `get_snapshot` on a timer in normal mode. State goes out as `void://snapshot` (flusher ~120 ms, monotonic `revision`). While status is `Hop…`, the UI also polls the snapshot so it does not stick on “waiting for Ack”.

### Status line

Example: `online · Hop OK · 12D3KooW… · live 1 · contacts 0 · bootstrap 1/2`

Until Hop exists, `via node` is appended (mailbox chat). While waiting for Ack — also `Hop…`.

| Fragment | Meaning |
|----------|---------|
| `online` | TCP to at least one bootstrap node |
| `via node` | Node is alive, **Hop not yet** (mailbox chat, no live circuit) |
| `Hop…` | `listen_on(…/p2p-circuit)` sent, waiting for Ack |
| `Hop OK` | Reservation accepted (or the UI confirmed it ~2.5 s later if the Ack event did not surface) |
| `no Hop` | Node is there, no reservation request pending |
| `live N` | Live TCP count: bootstrap + contacts |
| `contacts N` | Live chat peers (**excluding** bootstrap) |
| `bootstrap A/B` | `A` — how many seeds currently on TCP; `B` — how many addresses in the vault. `1/2` = one node live out of two in the list |

`1/2` is not an error: the client first holds **one** primary node (`147.78.64.22:4001`) and picks up the second after Hop. One node with `Hop OK` is enough for NAT and the mailbox.

### How two clients meet

```
Alice                         Bootstrap                         Bob
  │ TCP :4001 (no /p2p/ check)      │
  │ Identify /void/v1               │
  │ vault: live node PeerId         │
  │ listen …/p2p/<node>/p2p-circuit │
  │ ◄── ReservationReqAccepted ──── │
  │          “Hop OK”               │
  │                                 │
  │  dial …/p2p-circuit/p2p/<Bob>   │
  │  (after Hop; LAN/mDNS separate) │
  │                                 │
  │ Hello → Double Ratchet          │
  │ Encrypted  (optional onion wrap)│
```

1. One TCP to `IP:4001`. `/p2p/` is stripped from the dial (`DialOpts::unknown_peer_id()`); otherwise a stale PeerId in the vault breaks Noise in 1 ms.
2. After Identify the client rewrites the bootstrap in the vault to the node’s **live** PeerId.
3. Hop: one `listen_on(/ip4/…/tcp/4001/p2p/<node>/p2p-circuit)` **after Identify** (~1.5 s). Retry only if Hop is still pending (cooldown ~3 s), no Reserve spam. Status is **Hop OK** after `ReservationReqAccepted`; if the event never reached the UI — after ~2.5 s with live TCP.
4. Circuit to a contact — **after** Hop (pause ~8 s after Ack), one address of the live relay; on `NoReservation` pause ~45 s. LAN/mDNS is separate, not mixed into the same dial.
5. `DialBack` asks the peer to dial us over circuit (NAT asymmetry).
6. Offline mail uses the TCP that is already up to the node. It does not wait for Hop and it does not ride a Hop stream.

Two VOID copies on one vault open two TCPs to the same node — both go `yamux Closed` immediately. Hence the instance lock, refuse if `:50001` is taken, and in Tauri a single window.

### Network stack (`libp2p`)

| Layer | Current |
|-------|---------|
| Client listen | TCP `0.0.0.0:50001`. **No** QUIC listen |
| Dial bootstrap | one TCP to `host/tcp/port`; QUIC to the node is filtered out |
| Multiplexer | Yamux (up to 512 streams on the client; Hop on the node is sensitive to RR spam) |
| Channel | Noise |
| Identify | `/void/v1`; bootstrap is recognized by `agent_version` `void-bootstrap-node…`. `;cbor=1` on that string means the node reads and writes CBOR |
| Chat | `/void/chat/1.0.0`, JSON or CBOR `V1Packet` |
| Files (offer, fallback) | `/void/file/1.0.0` |
| File/voice offer and chunks | E2EE frames `VfP1` / `VfC1` inside `/void/chat` |
| DHT | `/void/kad/1.0.0`, `Mode::Server`, k-bucket **Manual** (addresses after live TCP) |
| Discovery | mDNS + Kademlia + bootstrap list |
| Relay | client: `relay::client`; Hop = `ReservationReqAccepted` |
| DCUtR / AutoNAT / UPnP | `Toggle::off` until `VOID_ENABLE_NAT=1` |

There is no dedicated chat server. Relay carries opaque circuit bytes. Offline envelopes **sit on the node** until fetch (`take_batch`) or TTL.

Kademlia `start_providing` — after Identify with a chat peer (not bootstrap). `kad.bootstrap()` — ~30 s **after** Hop Ack, not at first TCP (otherwise a second dial kills the session).

#### Reliability

| Mechanism | Behaviour |
|-----------|-----------|
| Dial bootstrap | one endpoint (`host/tcp/port`), cooldown, no parallel QUIC |
| Contact reconnect | tick ~5 s; circuit only after Hop, backoff ~45 s after `NoReservation` |
| Hop | one `listen_on` after Identify (~1.5 s); retry only if pending (cooldown ~3 s) |
| KAD | `kad.bootstrap()` ~30 s **after** Hop Ack, then every 5 min |
| E2EE Hello | on `ConnectionEstablished` with a contact (not bootstrap) |
| Outbound retry | `RESEND_GRACE` 1 s, exponential up to 300 s |
| Group voice | fan-out + retry `SendGroupMessage` (~8 s) until the WAV is gone |
| Undelivered | `outbox.bin` → small messages (`dm`/`group`/`group_sync`) sorted ahead of `voice_chunk`/`file_chunk`. With `2+` live v2 nodes, envelopes `≤ 58 KiB` JSON go over 2+/3-hop `mailbox onion` (`OfflineMailboxStore`, one envelope per cell; handoff is the return-path `Ack`). On 1-node networks or oversized blobs, direct `QueueStore` (with grant) or `OfflineMailboxStore`. Empty `Deliver` is a refusal and the letter stays in `outbox.bin`. Live `Encrypted` still retries; when that contact’s TCP comes up, the next tick sends, without waiting out the 300 s backoff |
| Offline mailbox | Idle poll every ~4 s. With `2+` live v2 nodes, polls all onion-reachable bootstraps via 2+/3-hop `mailbox onion` (`MailboxChallengeRequest` → signed `OfflineMailboxQuery`) and pipelines the next request immediately on non-empty `OfflineMailboxDeliver`. Direct TCP `OfflineMailboxQuery` (~500 ms between non-empty batches) is the fallback when no onion route exists |

### Finding a peer

You need **bootstrap multiaddrs** with `/p2p/<PeerId>` in the vault (after the first successful Identify the node PeerId is filled in). Built-in seed: `/ip4/147.78.64.22/tcp/4001/p2p/12D3KooWBPLbLPKy3s6u4b1WEfxz1qzHNWKfRAYPP5siQoEcEaMr`. Reference node: [`MarshalV/bootstrap_node`](https://github.com/MarshalV/bootstrap_node).

Sources (merged, deduped):

1. Built-in (`BUILTIN_VOID_BOOTSTRAP` / `VOID_BUILTIN_BOOTSTRAP`).
2. HTTP(S) list (`VOID_BOOTSTRAP_URL` / `VOID_BOOTSTRAP_PUBLIC_LIST_URL`), ~256 KiB. Optional `VOID_BOOTSTRAP_TRUSTED_HOSTS`, pin `VOID_BOOTSTRAP_TLS_LEAF_SHA256`.
3. `VOID_BOOTSTRAP` — comma-separated multiaddrs.
4. One-shot import of `void-bootstrap.txt` next to the binary → vault. Optional Ed25519 (`VOID_BOOTSTRAP_SIGNING_PUB_HEX`).
5. UI: bootstrap settings.

Clients also **gossip** public seeds to each other (`BootstrapGossip`, up to 32 addresses).

```powershell
$env:VOID_BOOTSTRAP = "/ip4/147.78.64.22/tcp/4001/p2p/12D3KooW..."
```

In the connect field: `multiaddr`, `IP`, or `IP:PORT`. A bootstrap in the seed list must have `/p2p/<PeerId>` (after connect it must match the node’s Identify).

### Protocol `/void/chat/1.0.0`

| Packet | Purpose |
|--------|---------|
| `Hello` | X25519 + identity signature, and ML-KEM-768 when bit `32` is set. Current clients sign bind v3: `ts`, `nonce`, and `caps` (±10 min). A session opens only when that signature is v3 and `caps` bit `1` (`HELLO_CAP_HEADER_AAD`) is set, on a direct path and over onion. Bit `2` is CBOR, bit `4` is the contact queue, bit `8` is MLS, bit `16` seals the ratchet header, bit `32` is the hybrid Hello. Those bits do not open a session by themselves. With bit `32` the first Hello carries `kem_ek` and an empty `kem_ct`; the reply carries `kem_ct`. `pq_sig` covers the v3 fields plus those bytes. A set bit with a bad signature or a missing ciphertext does not open a session. v1 and v2 may verify and do not create a session. A repeated ephemeral is rejected (last 256 per PeerId) and does not reset a live session. A Hello with `ts == 0` does not replace one either |
| `Encrypted` | Double Ratchet. With Hello bit `16` on both sides, `dh_pub`, `pn`, and `n` are zeros and the real header is in `sealed` |
| `Ack` | RR reply / empty mailbox / node accepted the letter |
| `MailboxChallengeRequest` / `MailboxChallenge` | One-time 32-byte `nonce` and `ts` for a signed fetch (`VOID_MAILBOX_QUERY_v1`, `±120 s` window). Implemented on both the bootstrap node (direct and over `Onion2` exit) and on a LAN desktop with no bootstrap |
| `OfflineMailboxStore` / `Query` / `Deliver` | PeerId slot (7 days). With `2+` live v2 nodes, the client sends `Store`, `MailboxChallengeRequest`, and signed `Query` over 2+/3-hop `mailbox onion` (`Onion2` tag `4`, even to directly connected nodes); the node delivers via `take_legacy_for_onion` (`62 KiB` JSON budget, small envelopes `≤ 12 KiB` prioritized ahead of bulk chunks) and restores the batch if the return cell fails. Direct TCP `Query { recipient }` (without signature when the Noise peer is that recipient, up to `512 KiB` per batch) is the 1-node fallback. Empty `Deliver` in reply to `Store` is a refusal |
| `PrekeyPut` / `Get` / `Offer` | Signed prekey plus a batch of one-time keys. The node stores that batch in `node_prekeys.bin` (refusal returns empty `QueueDeliver`). For another peer, `Get` returns `Offer` with the signed prekey and one one-time key, then deletes that key; when the owner queries their own `peer_id`, the node uses `peek` without burning an OPK. If the offer has no one-time key, the letter is sealed to the signed prekey alone (or hybrid ML-KEM-768). If nothing sealable comes back, no envelope is created and the letter stays in `outbox.bin`. An unsolicited `Offer` is ignored |
| `CreateQueue` / `QueueStore` / `QueueChallengeRequest` / `QueueChallenge` / `QueueQuery` / `QueueDeliver` | Contact queue (`HELLO_CAP_QUEUES`). The owner registers `queue_id`, a write token, and a signature; the grant goes inside E2EE (`queue_grant`). `QueueStore` is the envelope padded to 64 KiB. Used as the primary direct-TCP path when no 2+-hop onion route is available (1-node network) or when an envelope does not fit the onion cell (on rejection, falls back to `OfflineMailboxStore` for 60 s) |
| `GroupMls` / `MlsKeyPackage` | OpenMLS group handshakes (`MlsKeyPackage`, max 64 KiB) and group messages/Welcome/Commit (`GroupMls`, max 256 KiB), sent client-to-client on `/void/chat/1.0.0` |
| `BootstrapGossip` | seed and hop directory, not the mailbox. The node stores a neighbor address when the v1 hop-key signature checks out. An empty `sig2` leaves `learned_epoch` at 0 and the addresses are still written |
| `DialBack` | “dial me over circuit” |
| `Onion` / `OnionDrop` | `VOID_ONION_v1`. `OnionDrop` is accepted only from a bootstrap that advertised `;onion=` in its own Identify; inside — only `Hello` / `Encrypted` / `Ack`. The last layer still carries `src` |
| `Onion2` / `OnionDeliver` | `VOID_ONION_v2`. Fixed-size cell. If the peeled `next` is another peer, that hop forwards `OnionDeliver`. If `next` is the node itself, it opens the seal, runs the mailbox, and returns a new cell. No `src`. Used only when every hop on the path has a fresh descriptor |

Chat RR: request up to 4 MiB, response up to 16 MiB. One serde schema for `V1Packet`. The body stays JSON until both sides have announced CBOR: bit `2` in Hello between clients, or `;cbor=1` in the node’s Identify agent (the dispatcher does not send Hello). After that, requests are CBOR. The first Hello, sent before the peer’s announcement, stays JSON. A reply uses the same encoding as the request. Receivers always accept both: content-type `VC\x01\x01` (JSON) or `VC\x01\x02` (CBOR), else CBOR magic `d9 d9 f7`, else the first byte (`{`, `[`, `"`, or whitespace is JSON). In CBOR, `Vec<u8>` is a byte string; `[u8; N]` stays an array of numbers, so JSON and the mailbox bincode layout are unchanged. Field caps, independent of JSON expansion: `ct` 256 KiB, `ciphertext` 1 MiB, at most 64 envelopes in one `Store`, at most 1024 in one `Deliver`. `/void/file/1.0.0` stays JSON.

### End-to-end encryption (`protocol/void-session`)

| Stage | Algorithm |
|-------|-----------|
| Transport | **Noise** |
| Handshake | static + ephemeral **X25519** in `Hello`, **Ed25519** bound to `PeerId`. With Hello bit `32` on both sides the root also takes the ML-KEM-768 secret (`VOID_SALT_PQ`). `transport_sig` stays v3; `pq_sig` is the extra v4 signature |
| Ratchet | **Double Ratchet**: the initiator takes the first DH step right after `Hello`, then a new DH key on every speaker change; header (`dh_pub`, `pn`, `n`) and both PeerIds are AAD. This client turns that requirement on before the first frame. Hello bit `16` seals that header under its own key; the clear fields are then zeros |
| KDF | **HKDF-SHA256** |
| AEAD for chat / onion / offline `ct` | **ChaCha20-Poly1305** |
| Vault / journal / file cache | **AES-256-GCM** |
| File integrity | **BLAKE2b-512** (first 32 bytes) |
| Key memory | `zeroize` |
| Skipped keys | up to **4096** total, at most **1000** per header, TTL 1 h |

A session is not opened for a peer that signs only v1 or v2, or that sends frames without the header in AAD. A Hello with `ts == 0` does not reset a live session. **Update the node together with the client:** an old node on the onion path drops `ts`/`nonce`/`caps`, and a new `Hello` over onion will fail. Seed between an old and a new node will not complete either.

Offline envelope v3 (`protocol/void-envelope`):

- `ct` — ChaCha20-Poly1305. A new letter uses both DH shared secrets (signed prekey and one one-time key). An old letter uses one DH. See [Prekey](#prekey);
- inside `ct` — sender, `sender_pk`, `message_id`, `kind`, body, and a signature of the sender’s libp2p key over those, the recipient, and `eph`; body is padded (power of two from 512 B to 4 KiB, then multiples of 4 KiB);
- outside, `sender` and `kind` are empty, `sender_pk` is zero, `message_id` is a hash of the recipient and the real id (the node can dedupe repeats but cannot link letters of different recipients);
- external id, recipient, and `eph` are cipher AAD: the node cannot rewrite the id or redirect the envelope;
- the recipient accepts `dm` / `group` only if inner `sender_id` matches the signature; `group_sync` is from the signer;
- v3 and v2 (signed, fields in the clear) are accepted; v1 (unsigned) is dropped. **Incompatible with old clients** — update every participant.

On a PeerId slot the node sees the recipient, the time, and the size. On a queue it sees a short id and the 64 KiB bucket, not the recipient.

### Prekey

A new offline letter is sealed to the recipient’s **rotating X25519 prekey** and one **one-time prekey** when the node returns both: DH(ephemeral, signed prekey) and DH(ephemeral, one-time key). The one-time id sits inside the ciphertext. After open the recipient deletes that key; a second letter with the same id does not open. A signed prekey with an empty one-time batch still seals (single DH). If the node has no sealable prekey at all, no envelope is created and the letter stays in `outbox.bin`. The signed prekey lives 7 days and is rotated when less than 24 hours remain. The previous secret is kept until its own `not_after`, then dropped. The client publishes the signed prekey on the bootstrap (`PrekeyPut`, with the one-time pool) and in DHT `/void/prekey/<peer>`. The pool is not part of that DHT value, and `/void/opk/<peer>` is not written.

DHT value v2: `pk[32] || 0x02 || not_after[8] ||` owner signature. v3 appends the ML-KEM-768 encapsulation key after the expiry and uses mark `0x03`; the signature is `VOID_PREKEY_SIG_V3` over the X25519 key and that encapsulation key. v1 (no expiry) still verifies and is not used for seal. A letter sealed only to the signed prekey, when that prekey carries the encapsulation key, prefixes `ct` with `VQK1` and the KEM ciphertext. The envelope fields stay the same. A letter that also uses a one-time key stays on the two X25519 shares and does not add that prefix. The node source accepts a v3 put when the Noise peer is the claimed owner, the signature matches the identity key inside the PeerId, and `not_after` is in the future and at most 30 days out. An unsigned put is refused. `PrekeyOffer` is used only if the same signature and expiry check out, and only in answer to our own `PrekeyGet`. The current node source returns one one-time key and `kem_ek`, then forgets that key. A binary built before `node_prekeys.bin` does not.

The PeerId key is Ed25519 inside the PeerId, Edwards → Montgomery, the same conversion as `crypto_sign_ed25519_pk_to_curve25519`. It is not distributed. The recipient opens a letter with the current prekey secret, the previous one, the one-time keys still on disk, and this identity secret.

Leaking the libp2p identity still opens letters that were sealed to it. Letters sealed only to a prekey that has already been dropped do not.

### Offline mail

The live path is **not DHT**. When `2+` live bootstrap nodes have fresh v2 onion descriptors, the client prefers **2+/3-hop `mailbox onion`** (`Onion2`, tag `4`) for both storing (`OfflineMailboxStore`, up to `58 KiB` JSON per envelope — covering text and `11 KiB` offline voice/file chunks with ML-KEM-768) and fetching (`MailboxChallengeRequest` → `MailboxChallenge` → signed `OfflineMailboxQuery`), even for nodes it already has a direct TCP connection to. The entry hop `Ack` only means the cell was accepted; handoff is the storage node's `Ack` arriving on the return path. On a 1-node network (or for blobs exceeding the onion cell), the client falls back to direct TCP request-response.

1. Recipient offline → seal to a sealable prekey (and one one-time key when the offer has one). No sealable prekey → the letter stays in `outbox.bin` and is not sealed to the PeerId key. Small messages (`dm`/`group`/`group_sync`) are sorted ahead of `voice_chunk`/`file_chunk`. The node replies `Ack` if it stored. Empty `Deliver` is a refusal — the letter stays in `outbox.bin` and will retry later. `outbox.bin` is cleared on live delivery, not on this `Ack`.
2. Recipient comes online → idle poll every `~4 s`. Over `mailbox onion` (`2+` v2 nodes), the client runs `MailboxChallengeRequest` → `MailboxChallenge` → signed `OfflineMailboxQuery` (`VOID_MAILBOX_QUERY_v1`, `±120 s` window, single-use nonce). The exit node packs up to `ONION_DELIVER_MAX_JSON_BYTES = 62 KiB` per return cell (`take_legacy_for_onion`), prioritizing small envelopes (`≤ 12 KiB` JSON) ahead of bulk chunks, deletes the popped batch before replying, and restores it (`undo_box`) if the return cell fails; on any non-empty `OfflineMailboxDeliver`, the client immediately pipelines the next `MailboxChallengeRequest`. On direct TCP fallback (1 node), the client sends `OfflineMailboxQuery { recipient }` (up to `512 KiB` per batch, `~500 ms` pause between non-empty batches).
3. On direct TCP, the node accepts `OfflineMailboxQuery` when the Noise peer equals `recipient` OR when `VOID_MAILBOX_QUERY_v1` verifies. Over an onion exit, the previous hop is **never** treated as the owner: only a signed `OfflineMailboxQuery` drains the slot; an unsigned or foreign query gets `Ack` and leaves the slot untouched.

On a 1-node network (or when an envelope does not fit the onion cell), if the contact’s Hello has `HELLO_CAP_QUEUES` and the grant is still live, the sender uses the contact queue over direct TCP: `CreateQueue`, an E2EE grant, and a `QueueStore` blob padded to 64 KiB so text and voice are the same length on the wire. That `Ack` is the handoff, and the PeerId `OfflineMailboxStore` is not sent on that path (on rejection, the client falls back to `OfflineMailboxStore` for 60 s). The node log is a short `queue_id` and the bucket, not the recipient PeerId. Without a live grant the PeerId slot is the copy the recipient reads.

Node limits on the PeerId slot: at most 4096 slots (a new slot past that is refused), 7 days from accept, up to 1024 envelopes and 32 MiB in one slot. The uploader is not stored, and there is no per-uploader rate. A queue is at most 4096 ids, 14 days, 1024 blobs and 64 MiB. The 600-request window and the 256-envelope / 8 MiB uploader cap are what `protocol-conformance` and the LAN desktop still check. The node binary does not.

With bootstraps configured, letters go only to them, and the client refuses `Store` from anyone else. Without bootstrap (LAN), connected peers get copies. The desktop then answers Query from local `relay_mailbox.bin` only after `MailboxChallenge` and a signature, with the same per-uploader rate and volume as `protocol-conformance`. The node’s PeerId slot does not apply that rate. Kademlia on the desktop and on the node accepts a signed prekey. Neither writes `/void/mailbox/` or `/void/opk/`. A mailbox record already stored stays until its TTL. The desktop does not publish a DHT mailbox.

### Onion (`VOID_ONION_v2`)

A layer **on top of** libp2p and E2EE. This is not a hidden route: one node, or two hops, still links the ends. The settings line still says the route is not anonymous when fewer than three hops are live.

```
Alice → Node A → [Node B → Node C] → Bob
```

| Live nodes with an onion key | Chain |
|------------------------------|-------|
| 0 | no onion — circuit / direct RR |
| 1 | one hop |
| 2 | both hops |
| 3+ | up to three; entry is a guard kept for 14 days |

v2 is wrapped only when every hop has a descriptor `{peer_id, onion_pk, epoch, not_after, operator, sig}` that is still inside its week and not more than 30 days ahead. Otherwise the client wraps v1.

What a hop sees on a **v2** cell:

| Party | Sees |
|-------|------|
| Entry | Alice’s IP and PeerId, the next hop, one of the buckets 2 / 16 / 64 KiB |
| Middle | neighbouring hops, the same bucket |
| Exit | Bob’s PeerId, the same bucket, the length of the sealed body. Not Alice’s PeerId |

The body is sealed to the X25519 key derived from Bob’s PeerId. `Hello` and `Ack` carry Alice’s PeerId inside that seal. `Encrypted` is demultiplexed by trying the live session. The reply is a new onion to that session peer. A v1 cell still puts Alice in `OnionDrop.src`, so an old hop on the path brings the pair back.

Other limits:

- live large file transfers (`VfC1` and live `Encrypted` > 4 KiB on a direct channel) stay on the live channel; offline `voice_chunk` and `file_chunk` (`11 KiB` each, ~48.5 KiB JSON with ML-KEM-768) fit inside 64 KiB `mailbox onion` cells;
- the guard is sticky for 14 days; middle and exit rotate with the 15-minute path and prefer a different IPv4 `/16`, a different IPv6 `/32`, and a different `VOID_OPERATOR` when that label is set;
- the same node is not used as both entry and exit;
- a hop key rotates every 7 days. The previous secret decrypts for one more day, then it is erased. A higher `epoch` with a valid signature replaces the key the client already stored;
- onion is not used for a live packet that is already on a direct channel to Bob (when > 4 KiB).

The live route (hop PeerIds) is shown in settings. Old nodes without `;onion=` are not put in the chain. A hop forwards the inner frame only after two-way Identify (`Received` and `Sent`), parses `next` as a PeerId, and rate-limits forwarding (600/min from the previous hop, 6000/min overall). Logs do not record `next` or `src`. This is not a mixnet and not protection against a global observer. DCUtR (if enabled) can open a direct channel and link IPs again.

### Files (`src/file_transfer.rs`)

| Parameter | Value |
|-----------|-------|
| Chunk | 32 KB |
| Max size | 512 MB (0 bytes allowed) |
| Offer / Accept | E2EE `VfP1` in `/void/chat`; `/void/file` if the peer is already connected |
| Chunks | E2EE `VfC1` in `/void/chat` |
| Cache | `%APPDATA%\VOID\files` (and equivalents) — AES-256-GCM, `*.vfc` |
| Cache key | HKDF-SHA256 from the master key (`VOID_FILE_CACHE_v1`) |
| “Download” | copy to `Downloads/VOID Messenger/` |
| Delete from chat | cache only |
| Over circuit | ~64 KB/s |

The filename in the offer is seen by whoever terminates the connection (the peer; with `/void/file` — also whoever sees that substream). Over relay without an E2EE offer, metadata should not leak to the node.

On the wire a file is `VZDF` (deflate) when the wrapped bytes are shorter than the original (after stripping common image/audio/video/PDF/Office metadata via `metadata_strip`). JPEG, PNG, GIF, WebP, MP3, M4A, AAC, Ogg, Opus, MP4, WebM, MOV, ZIP, gz, xz, 7z, RAR, and FLAC are left unchanged. The offer hash is BLAKE2b-512 of the bytes that are chunked, truncated to 32 bytes (the field is still named `sha256`). After that check the recipient inflates `VZDF` and writes the original file. Offline, the client reads at most 64 MiB and sends `file_chunk` (`11 KiB` per chunk so each ML-KEM-768 v3 envelope fits a 64 KiB `mailbox onion` cell) when the wire form is at most 8 MiB. The hash on that path is of the packed bytes. Anything larger waits for a live `VfC1`.

### Voice (`src/voice.rs`)

Recording is mono 48 kHz 16-bit PCM and stops at 60 seconds (`cpal`; helper CLI flags: `--voice-record`, `--voice-play`, `--voice-probe`, `--voice-diag`). A longer WAV already on disk is cut to 60 seconds before send. Into chat — `VoiceMeta` (`duration_secs` ≤ 60); the WAV is sent as a file with auto-accept. On the wire the PCM is IMA ADPCM (`VVAD`, about 1.4 MiB for a full minute). The live offer hash is of those `VVAD` bytes; the recipient checks it, then writes a normal WAV. Offline pieces are `voice_chunk` (`11 KiB` per chunk, fitting 64 KiB `mailbox onion` cells), at most 3 MiB assembled, then unpacked to WAV with no second hash. Voice WAV files are intentionally skipped by `metadata_strip` (which strips metadata from ordinary file attachments).

### Groups (`protocol/void-session`)

Member list in the vault + thread `group:<id>`. A new group is MLS only when every selected member has already announced Hello bit `8` (`HELLO_CAP_MLS`). Any member without that bit keeps the whole group on pairwise fan-out, and an existing pairwise group is not upgraded later. An MLS group refuses a later invitee who has not announced the bit. Text in an MLS group is one OpenMLS ciphertext (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`) inside `V1Packet::GroupMls` on `/void/chat`, delivered to each member. Voice and files stay per-peer, each with its own `transfer_id`. The joiner sends `MlsKeyPackage`; the creator answers with Welcome to that member and Commit to the others. After someone leaves, the creator commits the removal. A second copy of that Commit is rejected, and the leaver's old state does not open later epochs. The OpenMLS storage snapshot lives in `vault.bin` under the same master key. Group voice is queued and retried until the WAV is gone. Invite: `void://group/…`, with `&mls=1` when the group is MLS. The creator signs the roster: `version` plus a signature over `group_id ‖ version ‖ name ‖ members`, and one trailing `0x01` when the group is MLS. A snapshot is applied only when `version` is greater than the local one and the signature checks out. An unsigned sync from the creator is refused. Anyone else may only add or remove themselves, and that does not move `version`. `group_leave` — from the member or the creator, `group_delete` — creator only. A live or offline message is stored only when both we and the sender are in the roster. A member who still holds an epoch can read what that epoch carried.

### Local storage

Directory (override with `VOID_DATA_DIR`):

| OS | Path |
|----|------|
| Windows | `%APPDATA%\VOID` |
| Linux | `~/.local/share/VOID` |
| macOS | `~/Library/Application Support/VOID` |

| File / folder | Contents | Protection |
|---------------|----------|------------|
| `void.key` | Wrapped master key (`VOIDKEY3`, old `VOIDKEY2` still opens) | Password + Argon2id (64 MiB) + AES-GCM, AAD = file type |
| `vault.bin` | Nickname, keys, contacts, groups, bootstrap | AES-256-GCM |
| `chat_journal.bin` | Conversations | AES-256-GCM |
| `outbox.bin` | Undelivered | AES-256-GCM |
| `files/` | Attachment cache `*.vfc` | AES-256-GCM |
| `voice/` | WAV recordings and `void_voice.log` | data directory |
| `void.pwd` | “Remember password” | Windows: Credential Manager + DPAPI-encrypted file (`windows-dpapi`, fallback AES-256-GCM); Linux/macOS: AES-256-GCM (`VOIDPWD1`, key derived from `$USER` + home path) |
| `void.instance.lock` | One process per vault | Windows: exclusive `share_mode(0)`; Linux/macOS: plain lock file (single-instance enforced via port `50001` / `tauri-plugin-single-instance`) |
| `hello_seen.bin` | Last 256 ephemeral keys of accepted `Hello` per peer. A `Hello` with `ts == 0` does not reset a live session | on disk |
| `offline_prekey.bin` | Current and previous signed-prekey secrets, 16 one-time prekey secrets, spent OPK IDs, and ML-KEM-768 decapsulation keys | unencrypted bincode on disk |
| `relay_mailbox.bin` | Local mailbox only on LAN without bootstrap | on disk, unsealed (unlike the node) |
| `void-client.log` / `void-client.log.1` | Rotating client log (5 MiB rotation; placed next to the executable if writable, else in `VOID_DATA_DIR`) | plain text |

> Never give the vault password together with `void.key` and `vault.bin`.

---

## Privacy and threat model

VOID **hides content** from the network and from bootstrap. VOID **does not hide** that you are online or which IP you used to reach the node.

Typical path behind NAT is one Hop (or LAN):

```
Alice ──E2EE──► Relay/Bootstrap ──► Bob
```

Relay does not see plaintext, but **can** match IP↔PeerId, the circuit pair `src→dst`, and volume/time. A PeerId mailbox slot still names the recipient; however, when `2+` independent bootstrap nodes have fresh v2 descriptors, both `OfflineMailboxStore` and signed `OfflineMailboxQuery` travel over 2+/3-hop `mailbox onion` so the storage/exit node does **not** see the sender's or recipient's IP (the entry hop sees the client IP and next hop, not the recipient or mailbox payload). A contact queue hides the recipient PeerId from the operator (showing a short `queue_id` and a 64 KiB bucket), though current `QueueStore` runs over direct TCP.

| Observer | Text / files / voice | Sender IP | Who you are |
|----------|----------------------|-----------|-------------|
| Peer | Yes | Yes if the channel is direct (LAN). Through one relay — usually not | PeerId + nickname |
| Bootstrap operator (single node / Hop) | No | **Yes** | PeerId, circuit `src`/`dst`. A queue shows a short id and the bucket; a PeerId slot shows the recipient, not the uploader |
| Mailbox exit operator (`2+` independent v2 hops) | No | No (sees entry/middle hop, not client IP) | PeerId slot `recipient`, size, time — not uploader/fetcher IP |
| Another DHT peer | No | No (except mDNS on LAN) | sometimes a prekey publisher |

The stable identifier is **PeerId** (as long as the vault lives). This is **pseudonymous E2EE**, not Tor. Do not use VOID if the threat model is “a global observer or colluding operators must not know who wrote to whom”.

One node is the minimum mode for current VOID (discovery, Hop, mailbox). The Hop reservation still shows who met whom. A queue hides the recipient PeerId. Onion (for both chat and offline mailbox) splits sender IP and recipient knowledge only when entry and exit are operated by different people — see [onion](#onion-void_onion_v2).

---

## Stack

- **Language:** Rust 2021
- **Network:** libp2p 0.56
- **Desktop:** Tauri 2.6 (`frontend/` + `src-tauri/`, UI i18n in `ru`/`en`/`fr`/`de`/`es`/`it`); optional egui 0.29 (`egui-ui`, default crate feature)
- **Audio:** cpal + hound; WinMM fallback on Windows
- **Crypto & compression:** x25519-dalek, curve25519-dalek, ml-kem, openmls / openmls_rust_crypto, chacha20poly1305, aes-gcm, argon2, hkdf, sha2, blake2, zeroize, flate2

The Tauri package (`src-tauri`) depends on `p2p-messenger` with `default-features = false` — no egui.

---

## Install and run

You need **Rust** ≥ 1.77.2 (`stable`) and [Tauri CLI](https://v2.tauri.app/start/prerequisites/).

### Tauri (main client)

```bash
git clone https://github.com/MarshalV/VOID.git
cd VOID
cargo tauri dev
# release (MSI/NSIS/deb/dmg):
cargo tauri build
```

Scripts put installers in the root `target/`: `build.bat` (Windows, kills running `app.exe` / `VOID-P2P-Messenger.exe` before linking), `./build.sh` (Linux), `./build_mac.sh` (macOS).

One vault — **one** process. A second copy will not start (`void.instance.lock` / port 50001). If VOID is already in the tray, the shortcut opens the same window.

### egui (optional)

```bash
cargo run --release --features egui-ui
```

On Linux, egui may need `libxcb`, `libxkbcommon`, `libwayland-dev`.

On first launch you set a vault password. A nickname like `User_1A2B` can be changed in settings.

### Connecting

1. Your Peer ID is in settings.
2. A contact is by Peer ID (not a bare IP without `/p2p/<PeerId>`).
3. Bootstrap in the seed list; status `bootstrap 1/N` and **Hop OK** (not a stuck `Hop…`). `1/2` means one of two vault nodes is live — enough for chat.

---

## Client configuration

| Variable | Purpose |
|----------|---------|
| `VOID_DATA_DIR` | Data directory instead of `%APPDATA%\VOID` |
| `VOID_BOOTSTRAP` | comma-separated multiaddrs |
| `VOID_BOOTSTRAP_URL` | URL of a text seed list |
| `VOID_SKIP_PUBLIC_BOOTSTRAP_LIST` | Do not fetch the built-in public list (compile-time constant `VOID_BOOTSTRAP_PUBLIC_LIST_URL` in `src/bootstrap.rs`) |
| `VOID_BOOTSTRAP_TRUSTED_HOSTS` | Allowed hosts for the URL list |
| `VOID_BOOTSTRAP_TLS_LEAF_SHA256` | Pin SHA-256 of the HTTPS leaf DER |
| `VOID_BOOTSTRAP_SIGNING_PUB_HEX` | Ed25519 for list signature |
| `VOID_BOOTSTRAP_URL_SIG_HEX` | Signature of the URL-list body |
| `VOID_DISABLE_MDNS` | Disable LAN discovery |
| `VOID_ENABLE_NAT` | `1` — enable DCUtR, AutoNAT, UPnP (off by default) |
| `VOID_APPLY_FIREWALL_RULE` | Allow firewall edits (`egui-ui` build only, Windows/macOS) |
| `VOID_SKIP_SUBNETS` | Extra CIDRs of “junk” listen addresses |
| `VOID_BUILTIN_BOOTSTRAP` | Bake seeds in at build time |
| `RUST_LOG` | Default `p2p_messenger=debug,libp2p=warn`; `void_net=debug` — addresses in logs |

What the node still sees: [Privacy](#privacy-and-threat-model).

---

## Running your own infrastructure

Your own bootstrap/relay nodes speed up discovery and NAT.

### Reference: `void-bootstrap-node`

> 🔗 **[github.com/MarshalV/bootstrap_node](https://github.com/MarshalV/bootstrap_node)**

| Role | What it does |
|------|----------------|
| **Kademlia Server** | Entry into `/void/kad/1.0.0` |
| **Circuit Relay v2** | Hop for clients behind NAT; opaque circuit bytes |
| **Offline mail / prekey** | Queues and the PeerId slot on `/void/chat`. A queue is fetched after the owner’s signature (`QueueChallengeRequest` → `QueueQuery`), not because the TCP peer matches. The PeerId slot is returned on direct TCP when `recipient` is that TCP peer, OR directly / over an onion exit after `MailboxChallengeRequest` → signed `OfflineMailboxQuery` (`VOID_MAILBOX_QUERY_v1`, `62 KiB` JSON budget with small-envelope priority for onion replies). `relay_mailbox.bin` is encrypted (`VRM3`). At most 4096 queues, 14 days, 1024 blobs / 64 MiB each. The PeerId slot is 7 days and does not store the uploader. Refusal is an empty `Deliver`. `PrekeyGet` returns one one-time key and erases it before the reply (owner self-check uses `peek` without burning an OPK). Kademlia `put` keeps a signed unexpired prekey. A new `/void/mailbox/` put is refused while queues are on; a record already stored expires with its TTL. There is no `/void/queue/` key. `/void/opk/` is refused, and a one-time key is not added to the prekey value |
| **VOID-SEED** | `/void-seed/v1` on a separate TCP — list exchange **between nodes** |
| **Onion hop** | Identify `void-bootstrap-node/0.4;onion=<pk>;osig=…;epoch=…;until=…;op=…;osig2=…;cbor=1`. Unwrap v2 (fixed cell) or v1 (JSON inside the cell) and forward only after two-way Identify (`Received` + `Sent`). When the peeled `next` is this node, open the seal and run the same queue and mailbox operations as a direct request (`OfflineMailboxStore`, `MailboxChallengeRequest`, signed `OfflineMailboxQuery`, `CreateQueue`, `QueueStore`, `QueueChallengeRequest`, `QueueQuery`). The previous hop is never treated as the owner: unsigned `OfflineMailboxQuery` is denied, while a signed `VOID_MAILBOX_QUERY_v1` query is drained via `take_legacy_for_onion` (`62 KiB` JSON budget, small envelopes `≤ 12 KiB` first). The inbound request stays a short `Ack`. The handoff `Ack` / `Deliver` is a new cell on the reply path. A query batch (queue or legacy slot) is put back if that cell cannot be built. v1 has no return path: a store may stay, a query is not consumed. The outer `/void/chat` frame is CBOR only when that next hop announced it. The hop key rotates weekly; the previous secret lasts one more day. v2 replay is BLAKE2b-128 of `eph` and the slot ciphertext, 14 days. v1 replay is the 32-byte `eph`, one hour, at most 8192 keys. The two caches are separate and stay in memory. Forward of someone else’s cell is limited to 600/min per previous hop and 6000/min overall. A mailbox reply is not counted. Logs do not record `next` or `src` |

Live `V1Packet::Encrypted` is **not** forwarded as a chat server. Circuit and mailbox are separate paths. Onion is another: the node sees the next hop, not plaintext.

#### Node libp2p

| Component | Setup |
|-----------|-------|
| Transports | TCP + QUIC, `LISTEN_PORT` (4001) |
| Identify | `/void/v1`, `void-bootstrap-node/…;onion=…;cbor=1`. `;cbor=1` is `HELLO_CAP_CBOR` for the dispatcher |
| Kademlia | `/void/kad/1.0.0`, **Mode::Server**. `put` accepts `/void/prekey/*` (owner signature, expiry ≤ 30 days). `/void/mailbox/*` and `/void/opk/*` are refused. A mailbox record already in the store is not deleted. Any other key is refused |
| Relay | Default + NAT-oriented limits |
| Logs | `RUST_LOG` default **info**. Connect and circuit events are `debug` and do not print the client IP or `src` / `dst` |

The client vault needs the **current** `/p2p/<PeerId>` of this node (banner at process start). Stale node key + stale `/p2p/` in the client = TCP for 1 ms and silence.

#### Protocol `/void-seed/v1`

Node-to-node list exchange (not client chat): X25519 PFS, HKDF-SHA-512, ChaCha20-Poly1305, Ed25519 of the same pair as the libp2p `PeerId`. The signature covers direction, both ephemeral keys, the signer’s PeerId, timestamp, and (on the client) the server PeerId. `protocol_version` inside AEAD is a version marker, not access control. The server writes the actual TCP IP into `known_nodes.json`. An old node will not complete handshake with this one — update all of them.

#### Node state

| File | What | Share |
|------|------|-------|
| `bootstrap_peer.key` | Node identity | **no** |
| `known_nodes.json` | Other bootstraps (AEAD-sealed `VNS1` with key from `bootstrap_peer.key`) | **no** (cannot be read without `bootstrap_peer.key`) |
| `relay_mailbox.bin` | Offline envelopes (encrypted `VRM3`/`VRM2` with a key from `bootstrap_peer.key`; slots are hashes) | **no** |
| `node_prekeys.bin` | Signed prekeys and one-time prekey pool (encrypted `NPK1` with `VOID_PREKEY_v1`) | **no** |
| `onion.key` | Hop X25519 secret(s) for `VOID_ONION_v1`/`v2` (7-day rotation + 1-day grace) | **no** |
| `void.lang` | Saved startup language (`en`/`ru`/`ch`/`fr`) | yes (non-sensitive) |

#### Node environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `LISTEN_PORT` | `4001` | libp2p TCP+QUIC |
| `SEED_PORT` | `4010` | `/void-seed/v1` |
| `SEED_BIND` | `0.0.0.0:$SEED_PORT` | seed bind |
| `PUBLIC_HOST` | empty | advertised host |
| `PUBLIC_LIBP2P_PORT` | empty | external libp2p TCP port (if different from `LISTEN_PORT`) |
| `PUBLIC_SEED_PORT` | empty | external seed TCP port (if different from `SEED_PORT`) |
| `AUTO_PORT_FORWARD` | `0` | `1` — UPnP TCP mapping for `LISTEN_PORT` and `SEED_PORT` |
| `CLOUDPUB_CONFIG` | auto-search | path to CloudPub (`clo`) config |
| `CLOUDPUB_AUTO_PUBLISH` | `0` | `1` — auto-publish ports via CloudPub (`clo`) |
| `VOID_OPERATOR` | empty | operator label advertised in Identify (`;op=...`, ≤ 32 bytes) |
| `VOID_LANG` | empty | startup language (`en`, `ru`, `ch`, `fr`) |
| `RUST_LOG` | `info` | logs |

```bash
git clone https://github.com/MarshalV/bootstrap_node
cd bootstrap_node
cargo run --release
```

Forward: **TCP 4001**, **UDP 4001**; **TCP 4010** only for other bootstrap nodes.

```
/ip4/<PUBLIC_IP>/tcp/4001/p2p/<PEER_ID>
```

The client does not use the node’s QUIC address in seed for dial (it breaks live TCP). One node can introduce two peers behind NAT (Hop + mailbox). For network resilience — **2–3 nodes in different networks**. One is not enough for routing anonymity.

---

## Specification, vectors, and harness

Wire rules for a second implementation are in [`spec/`](spec/README.md) (Russian): identity, Hello, session, attachments, envelope, discovery, rendezvous, seed, onion, groups. The catalog is bytes on the wire and what a node must do with them. It does not include the vault, the window, this client's listen port, or reconnect timers.

Three checks, none of them opens a window:

| Check | Command | What is green |
|-------|---------|----------------|
| Wire crates | `cargo test -p void-frames -p void-session -p void-envelope -p void-onion -p void-kad-rules -p void-mls` | Frames, Hello and ratchet, envelope, onion (no `kad`), DHT value check, OpenMLS |
| Facade and vectors | `cargo test -p void-protocol --lib` | The re-export still type-checks, and the JSON in [`spec/vectors/`](spec/vectors/README.md) matches |
| Harness | `cargo test -p protocol-conformance` | Two `SecureSession`s exchange Hello and ratchet frames. `MailboxNode` applies the node rules for `Store` / `Query` |
| CI | [`.github/workflows/protocol.yml`](.github/workflows/protocol.yml) | Facade vectors and the harness on push and pull request |

The vector files are part of the repository. CI checks them out and compares; it does not regenerate them. `UPDATE_VECTORS=1` rewrites the JSON from `protocol/src/vectors.rs`. Set it only when the wire bytes are supposed to change. The secrets in those files are test seeds.

```powershell
$env:UPDATE_VECTORS='1'
cargo test -p void-protocol --lib vectors
Remove-Item Env:UPDATE_VECTORS
```

What the JSON pins is listed in [`spec/vectors/README.md`](spec/vectors/README.md): Hello v3 accepted and Hello with `ts` outside the 600-second window, ephemeral replay (a per-peer cache of the last 256 keys, not a signature check), four ratchet round-trips where `dh_pub` changes each turn, a tampered ratchet header that fails decrypt without moving state, envelope v3 seal/open, rejection of unsigned `v = 1` and of a v3 ciphertext relabeled as v2, a prekey whose `not_after` is already past, onion v2 on 1, 2, and 3 hops, and a hop secret that does not open the cell.

`protocol-conformance` depends only on `void-protocol`. The mailbox is in memory: `Query` answers the owner only, a batch is deleted before the reply, mail lives 7 days from accept time, one uploader is capped at 256 envelopes and 8 MiB in one box, the store window is 60 seconds / 600 requests / 600 envelopes / 48 MiB of `|ct|`, and a new box past 4096 is refused. An outer envelope that is not v3 is refused. The LAN client in `src/relay_mailbox.rs` uses the same quotas except the box ceiling, which is 256 there.

---

## 31 October 2026

What landed in this tree that day. Stages D and E are in the desktop, in `protocol/void-envelope`, and in the current `void-bootstrap-node`. [`spec/`](spec/README.md) is the wire catalog. Where the in-memory harness still checks the older PeerId quotas, the spec says so.

### D. One-time prekeys

A new letter seals with two Diffie–Hellman shares when both keys exist: DH(ephemeral, signed prekey) and DH(ephemeral, one one-time key). The one-time id (16 bytes) is inside the ciphertext and in the cipher AAD. It is not a field the node can read. `seal_with_opk` refuses an all-zero id.

The recipient keeps a pool of 16 one-time keys (`offline_prekey.bin`) and publishes the signed prekey under `/void/prekey/<peer>`. The pool goes out as `PrekeyPut` and is not written under `/void/opk/<peer>`. In this crate, `PrekeyOffer` returns the signed prekey and one one-time key, then deletes that key. Opening the letter deletes the same key on the recipient; a second letter with that id does not open. The signed prekey still lives 7 days and rotates when less than 24 hours remain. The previous secret stays until its own `not_after`.

What the node returns:

- `PrekeyGet` removes one one-time key, saves the file, then returns it with the signed prekey. An id already handed out is not returned again. An expired signed prekey drops the rest of the pool.
- An offer with no one-time key seals to the signed prekey alone (one DH) and is still uploaded.
- If the node has no sealable prekey, the letter stays in `outbox.bin`. It is not sealed to the X25519 key derived from the recipient PeerId.
- Opening tries, in order, the current signed-prekey secret, the previous one, the one-time keys still on disk, and that identity secret. Old letters sealed only to the identity key still open. A letter sealed only to a prekey that has already been dropped does not.

### E. Contact queues

The recipient creates `queue_id` (32 random bytes), a `write_token`, and a fresh Ed25519 owner. That owner is not the recipient’s PeerId. `CreateQueue` carries `queue_id`, the owner public key, the write token, an expiry, and the owner’s signature over `VOID_QUEUE_CREATE_V1`. The node index in `void-envelope` keys the box by `queue_id`.

The grant (`queue_id`, `write_token`, expiry) goes to the sender inside E2EE, before the chat message, and only after that contact’s Hello has bit `4` (`HELLO_CAP_QUEUES`). The sender’s `QueueStore` is the sealed envelope plus a random tail, exactly 64 KiB, so text and voice are the same length. A blob that does not fit is not queued. The write proof is SHA-256 of the token, the queue id, and the blob. `QueueQuery` is signed by the same owner key (`VOID_QUEUE_QUERY_V1`).

The queue lives 14 days. After 64 stores, or when less than 24 hours remain, the owner makes a new queue. The previous id is kept and still drained until its expiry. Secrets sit in the vault (`ContactQueueRecord`), not on the node. A Store log line is `queue=` plus the first 8 bytes of the id in hex, then ` bucket=65536`. It does not contain the recipient PeerId.

The node decodes `CreateQueue` and `QueueStore`. With a live grant and TCP to the node, the client sends only `QueueStore` and treats that `Ack` as handoff. The PeerId copy is sent when there is no live grant, when TCP is down, or when the blob does not fit the 64 KiB bucket. While TCP is down and an onion entry is up, the client still sends the PeerId copy, not the queue.

### Also that day

- **Onion mailbox.** `Store` and `Query` can sit in a v2 cell with no outer sender. The hop `Ack` only means the cell was accepted. Handoff is the `Ack` that comes back on the reply path. One envelope per cell. While TCP to the node is already up, the client sends Store and Query on that connection instead.
- **Hop replay.** A v2 cell whose slot-0 key (BLAKE2b-128 of `eph` and the slot ciphertext) was peeled in the last 14 days is dropped and not forwarded.
- **Fetch.** The node answers a queue after `QueueChallenge` and the owner signature. It answers `OfflineMailboxQuery { recipient }` for the PeerId slot when the TCP peer is that recipient. It does not implement `MailboxChallengeRequest`. The client polls that PeerId query on the open TCP, starting at connect and then about once a second, with zero `ts` / `nonce` / `sig` left off the frame. It also challenges its own queues.
- **Live retry.** When a contact’s TCP appears, that peer’s pending sends go out on the next tick instead of sitting on the backoff (up to 300 s).

## 1 November 2026

### F. MLS for groups

Group text can use OpenMLS 0.9 (`MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`, RustCrypto) in `protocol/void-mls`. The group id is the existing 32-hex id. The device snapshot (signer, group ids, OpenMLS storage) is a field of `vault.bin` and uses the same master key. Vault JSON plaintext may be up to 2 MiB.

Hello bit `8` is `HELLO_CAP_MLS`. A new group is MLS only when every selected member has already completed Hello with that bit. Otherwise the group stays pairwise. A pairwise group is not turned into an MLS group by a later sync. An MLS roster refuses a peer who has not announced the bit. The roster signature is unchanged for a pairwise group; an MLS roster signs one extra `0x01` byte. Invite links add `&mls=1` only for an MLS group.

The creator opens the group. A joiner sends `MlsKeyPackage`. The creator answers with Welcome to that joiner and Commit to the other members. Text is one `V1Packet::GroupMls` (at most 256 KiB) carrying the same ciphertext to each member on `/void/chat`. Voice and files stay on the pairwise fan-out. A retry seals a new generation; it does not replay the old ciphertext. A second process of the same Commit fails. After removal, the leaver's saved state does not open the next epoch. `group_sync` is still the ACL bootstrap, pairwise, before the member is in the tree.

The running node does not speak MLS. These frames are client-to-client on `/void/chat`.

### G. Header encryption, hybrid Hello, and checks

Hello bit `16` is `HELLO_CAP_HEADER_ENC`. When the peer announced it, the Double Ratchet header is sealed with its own key. The clear `dh_pub`, `pn`, and `n` are zeros. The sealed header is a random 12-byte nonce plus ChaCha20-Poly1305. Header keys come from the shared root before Alice's kickoff. A clear-header peer is unchanged. Live `Encrypted` mail inside an Onion v2 cell with a sealed header uses tag `5`.

Hello bit `32` is `HELLO_CAP_PQ`. The first Hello carries an ML-KEM-768 encapsulation key. The reply carries the ciphertext. `transport_sig` stays the v3 binding, so an old client still verifies it. `pq_sig` is a second signature over that binding plus the KEM bytes. The session root mixes the KEM secret only when both sides have it. A PQ bit with a bad or missing ciphertext does not open a session. Prekey v3 signs the X25519 key and the encapsulation key (`VOID_PREKEY_SIG_V3`, DHT mark `0x03`). A hybrid offline letter keeps the same envelope fields and prefixes the ciphertext with `VQK1` and the KEM ciphertext. The node forwards that blob and checks the v3 prekey signature. The seed list in msg4 is accepted only after the server signs both PeerIds and a timestamp.

`fuzz/` has cargo-fuzz targets for `V1Packet`, the offline envelope, onion v2, and a seed frame. They are outside the workspace. libFuzzer was not run on this Windows machine. `spec/models/hello_query.pv` is a ProVerif model of the Hello binding, the first ratchet AAD, and the queue-query signature. ProVerif was not run on that file. It is a model of those messages, not a proof of the Rust.

Seed msg2 signs the server PeerId and a timestamp. msg3 signs the client PeerId, the timestamp, and the server PeerId. msg4 is a server confirmation over both PeerIds and a timestamp (`/void-seed/v1|both|…`). The client drops the peer list when that signature fails. The first seed body stays 32 random bytes, so the client PeerId is not in msg2. An old seed peer that still sends a bare `SeedResponse` does not finish the handshake.

This is source. The installed desktop and a node process built earlier do not contain F or G until they are rebuilt.

## Status

**Alpha.** Vault/journal format may still change.

### Done

- [x] P2P + Double Ratchet + Noise + Hello bound to identity
- [x] Kademlia `/void/kad/1.0.0` after Hop (`kad.bootstrap` ~30 s)
- [x] Relay v2 Hop (`ReservationReqAccepted` / UI `Hop OK`)
- [x] Vault, journal, outbox, one process per vault + single-instance in Tauri
- [x] Direct chats and groups (group voice with retry)
- [x] Offline mail via bootstrap (batches + deletion on the node)
- [x] Delivery and read receipt
- [x] Voice and files (E2EE `VfP1`/`VfC1`, empty files, cache, Downloads)
- [x] Tauri UI (push-snapshot) + optional egui
- [x] Tray / beacon; a second launch raises the same window
- [x] `VOID_ONION_v2` when every hop has a fresh descriptor (fixed 2/16/64 KiB cell, no sender in the last layer, weekly hop key, 14-day guard). v1 remains for a path that still has an old hop
- [x] `OnionDrop` only from advertised onion hops, inside only `Hello` / `Encrypted` / `Ack`
- [x] Offline envelope v3: sender signature, metadata inside ciphertext. A new letter is sealed to a sealable prekey and, when the offer has one, a one-time key. Without a sealable prekey the envelope is not created. The PeerId-derived key still opens old letters
- [x] Offline fetch & mailbox onion: with `2+` live v2 nodes, `OfflineMailboxStore`, `MailboxChallengeRequest`, and signed `OfflineMailboxQuery` (`VOID_MAILBOX_QUERY_v1`) run over 2+/3-hop `mailbox onion` (pipelined drain, `62 KiB` JSON reply budget with small-envelope priority, `11 KiB` offline chunks fitting 64 KiB cells); queue fetch runs after `QueueChallenge` and the owner signature; direct TCP `OfflineMailboxQuery` is the 1-node fallback
- [x] Contact queues (`HELLO_CAP_QUEUES`, 64 KiB `QueueStore`). Primary direct-TCP path when no 2+-hop onion route is available (1-node network) or when an envelope exceeds the onion bucket; PeerId slot is the fallback
- [x] Queue: at most 4096, 14 days, 1024 blobs / 64 MiB. PeerId slot: 7 days, no uploader id, no store rate limit. With bootstrap, the client does not accept `Store` from ordinary peers
- [x] Double Ratchet with a DH step on every speaker change. A session opens only after Hello bind v3 with the AAD bit, on a direct path and over onion. Header and both PeerIds are in AAD before the first frame
- [x] `Hello` freshness: `ts` (±10 min) and `nonce` in the signature. A `Hello` with `ts == 0` does not reset a live session
- [x] CBOR `V1Packet` after both sides announce `HELLO_CAP_CBOR` (Hello bit `2`, or `;cbor=1` on the node). Mixed peers stay on JSON. Field caps on `ct`, `ciphertext`, and Store size
- [x] Vault: Argon2id 64 MiB, AES-GCM with AAD (`VOIDKEY3`; old `VOIDKEY2` still opens)
- [x] Group roster has a creator-signed `version`. A replay of an older `group_sync` does not roll membership back. A message is stored only if the sender is in the roster
- [x] Kademlia `put` keeps a signed unexpired prekey. A new `/void/mailbox/` put is refused; there is no `/void/queue/` key, and a one-time prekey is not stored in DHT
- [x] A hop forwards an onion cell only after Identify, with a forward rate limit, and does not log `next` or `src`
- [x] Wire catalog in [`spec/`](spec/README.md) and known-answer vectors in [`spec/vectors/`](spec/vectors/README.md) (`cargo test -p void-protocol --lib vectors`)
- [x] Conformance harness `protocol-conformance`: two `SecureSession`s and an in-memory mailbox with the node Query / TTL / quota rules. No Tauri or egui
- [x] `protocol/` split into `void-frames`, `void-session`, `void-envelope`, `void-onion`, `void-kad-rules`, and `void-mls`. `void-onion` builds without libp2p and without `kad`. `void-protocol` re-exports the old paths for this release
- [x] Group text uses OpenMLS when every member has announced Hello bit `8`. A pairwise group stays fan-out. Voice and files stay per member. The epoch snapshot is in the vault
- [x] Hello bit `16` seals the Double Ratchet header. Hello bit `32` mixes ML-KEM-768 into the session root, with v3 kept as `transport_sig` and v4 as `pq_sig`. Prekey v3 signs the encapsulation key. A letter sealed only to that prekey prefixes `ct` with `VQK1`
- [x] Seed msg4 is a server signature over both PeerIds and a timestamp. `fuzz/` holds the four cargo-fuzz targets. `spec/models/hello_query.pv` is the ProVerif model. Neither libFuzzer nor ProVerif was run here

### Optional / not default

- [ ] DCUtR, AutoNAT, UPnP — only `VOID_ENABLE_NAT=1`

### Protocol plan

The wire catalog, the vectors, and the harness are in the tree. See [Specification, vectors, and harness](#specification-vectors-and-harness). Frames, the session (including groups until a later `void-groups`), offline envelopes, onion cells, and the Kademlia value check are separate crates under `protocol/`. `void-protocol` re-exports them so `void_protocol::…` keeps working for this release, then that facade goes away. The desktop stays in `src/`, `frontend/`, and `src-tauri/`, and depends on the facade and on each wire crate. `protocol-conformance` depends only on the facade.

The code stays [MIT](./LICENSE). Specification text — CC BY 4.0.

Out of spec, as this client’s local choices: vault layout, Tauri and egui, listen TCP `:50001`, one TCP to bootstrap, reconnect and Hop timeouts. Changing vault `format_version` does not change bytes on the wire.

| Piece | Where |
|-------|--------|
| Identity through groups | [`spec/00-overview.md`](spec/00-overview.md) … [`spec/10-groups.md`](spec/10-groups.md) |
| Hello, ratchet, envelope, prekey, onion | [`spec/vectors/`](spec/vectors/README.md) |
| Envelope v3, no stable cleartext sender | client and [`spec/05-envelope.md`](spec/05-envelope.md); vectors `envelope_v3_roundtrip`, `envelope_v2_reject` |
| Two sessions and the dispatcher mailbox | [`protocol-conformance`](protocol-conformance) |

Still ahead, in source as well as in the binaries: drop the `void-protocol` facade after this release; replace `libp2p-identity::PeerId` inside `void-session` and `void-envelope`; a two-process dump of an onion Store; ML-KEM on the letter that already uses a one-time key; a remove Commit sent by the member who is leaving; a vector for the skipped-key cap of 4096. `fuzz/` and `spec/models/hello_query.pv` are in the tree and have not been executed here. A test that is green only against the desktop program is a specification failure.

Reference dispatcher — [`MarshalV/bootstrap_node`](https://github.com/MarshalV/bootstrap_node). One dispatcher still sees the meeting. Onion does not cancel that until several independent nodes are on the path. A v2 cell has three size buckets. A path that still contains a v1 hop also shows the sender.

### Outside this plan

- [ ] Mobile builds
- [ ] Signed releases and reproducible builds
- [ ] External review of Hello + ratchet + envelope seal — against [`spec/`](spec/README.md) and [`spec/vectors/`](spec/vectors/README.md), not instead of them

---

## Security

Do **not** file vulnerabilities as a public issue. Write to the author privately.

The project has **not had an external audit**. Do not use VOID to protect people’s lives or freedom.

Practice in the code: E2EE only in chat; Hello bound to identity, with `ts`/`nonce`/`caps` in the v3 signature and a second v4 signature when the ML-KEM bytes are present; a `Hello` without `ts` does not reset a live session; ratchet header and PeerId in AAD, and that header sealed when Hello bit `16` is set; mailbox Query only for the owner and at most 4096 boxes on the node; offline mail sealed to a rotating prekey; group text in OpenMLS when every member announced bit `8`; group roster signed and monotonic; Kademlia refuses unsigned records; a hop forwards only after Identify. A v2 onion cell hides the sender from the exit; a v1 cell on a mixed path does not. Residual risks (IP at the node, PeerId, offline-mail recipient, Identify, onion-key gossip, a path shorter than three independent hops) — in [Privacy](#privacy-and-threat-model).

---

## License

[MIT](./LICENSE). No warranty.

---

<div align="center">

**Made with Rust 🦀 and a lot of `zeroize()`**

</div>
