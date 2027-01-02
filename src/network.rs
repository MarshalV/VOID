//! libp2p swarm, сетевой цикл и события UI ↔ сеть.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{mpsc as std_mpsc, Arc, Mutex, OnceLock};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use futures::StreamExt;
use libp2p::{
    autonat, dcutr, identify, kad, mdns, noise, ping, relay,
    swarm::{
        behaviour::toggle::Toggle,
        dial_opts::DialOpts,
        NetworkBehaviour, SwarmEvent,
    },
    core::transport::ListenerId,
    tcp, upnp, yamux, Multiaddr, PeerId, StreamProtocol,
};
use rand::RngCore;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::bootstrap::{
    addr_endpoint_key, addr_is_quic_v1, addr_is_tcp, bootstrap_tcp_dial_addr,
    canonicalize_bootstrap_ma, expand_transport_variants, parse_seed_dial_addrs,
    peer_id_from_multiaddr, prefer_tcp_if_available, void_bootstrap_multiaddrs,
};
use crate::shared_chat::SharedChatMessages;
use crate::crypto;
use crate::file_transfer;
use crate::offline_mail::{
    decode_mailbox, decode_opk_bundle, encode_mailbox, mailbox_record_key,
    opk_record_key, prekey_record_key, seal_for_recipient, seal_material, seal_with_opk, verify_opk,
    verify_prekey_offer, verify_signed_prekey, OfflineEnvelope, OneTimePrekey, SignedPrekey,
    MAILBOX_TTL_SECS,
};
use crate::relay_mailbox::RelayMailbox;
use crate::offline_publish::{
    accept_dht_as_full_handoff, EnvelopeHandoffState, PendingRelayQueue,
};
use crate::protocol::{
    build_delete_ack_json, build_delivered_receipt_json, build_v1_hello, build_voice_ack_json,
    chat_message_id_from_json,     delete_command_message_ids, is_delete_command_json,
    is_delivered_command_json, is_read_command_json, new_message_id, parse_decrypted_chat_frame,
    read_command_message_ids, verify_hello_transport_binding, verify_onion_pk_sig,
    validate_bootstrap_gossip_addrs,
    build_group_sync_json, build_group_leave_json, build_group_delete_json,
    transfer_id_to_hex, transfer_id_from_hex, per_peer_voice_transfer_id, ChatMessage,
    wrap_onion_packet, wrap_mailbox_onion, wrap_mailbox_onion_cbor, OnionHopHint,
    decode_v2_mail, decode_v2_mailbox, is_mailbox_onion_packet, onion_desc_fresh,
    verify_onion_desc, V2Mail,
    DecryptedChatFrame, FileMeta, OutgoingDeliveryStatus, VoiceMeta, V1Packet,
    ChallengeBook, mailbox_query_now, sign_mailbox_query,
};

struct OnionRuntime {
    keys: HashMap<PeerId, [u8; 32]>,
    bootstraps: HashSet<PeerId>,
    local: PeerId,
    relay_peers: HashSet<PeerId>,
    traces: Vec<OnionTraceItem>,
    live_hops: Vec<String>,
    dirty: bool,
    /// Одна цепочка на адресата (В-1): не выбираем новый exit на каждый пакет.
    path_by_dest: HashMap<PeerId, (Vec<(PeerId, [u8; 32])>, Instant)>,
    /// Адреса hop'ов из vault — разнообразие /16 и /32 IPv6 (С-4).
    hop_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    /// Н-2: журнал маршрутов выключен по умолчанию.
    trace_enabled: bool,
    /// Дескрипторы v2. Пусто — этот hop ещё на v1.
    descs: HashMap<PeerId, crate::onion::HopDesc>,
    /// Entry на две недели. Middle/exit живут в `path_by_dest` (15 мин).
    guard: Option<(PeerId, Instant)>,
}

const GUARD_TTL: Duration = Duration::from_secs(14 * 24 * 3600);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OnionTraceItem {
    pub dir: String,
    pub dest: String,
    pub hops: Vec<String>,
}

static ONION_RT: Mutex<Option<OnionRuntime>> = Mutex::new(None);
/// Исходящие RR, ушедшие entry-hop'у: его `Ack` — не доставка адресату (В-4).
static ONION_OUTBOUND_REQS: Mutex<
    Option<HashSet<libp2p::request_response::OutboundRequestId>>,
> = Mutex::new(None);

const ONION_TRACE_CAP: usize = 8;

fn onion_mark_outbound(id: libp2p::request_response::OutboundRequestId) {
    if let Ok(mut g) = ONION_OUTBOUND_REQS.lock() {
        g.get_or_insert_with(HashSet::new).insert(id);
    }
}

fn onion_take_outbound(id: &libp2p::request_response::OutboundRequestId) -> bool {
    match ONION_OUTBOUND_REQS.lock() {
        Ok(mut g) => g.as_mut().is_some_and(|s| s.remove(id)),
        Err(_) => false,
    }
}

enum MailboxOnionWait {
    Store {
        handoff: Option<Arc<ActiveHandoff>>,
        message_id: String,
        dest: PeerId,
        recipient: PeerId,
        env: OfflineEnvelope,
    },
    Challenge {
        dest: PeerId,
    },
    Query {
        dest: PeerId,
    },
}

const MAILBOX_ONION_QUERY_WAIT_TTL: Duration = Duration::from_secs(12);
const MAILBOX_ONION_STORE_WAIT_TTL: Duration = Duration::from_secs(20);
const MAILBOX_ONION_QUERY_COOLDOWN: Duration = Duration::from_secs(3);

struct ExpiredOnionStore {
    dest: PeerId,
    recipient: PeerId,
    env: OfflineEnvelope,
    handoff: Option<Arc<ActiveHandoff>>,
}

struct MailboxOnionMaps {
    by_token: HashMap<[u8; 16], (MailboxOnionWait, Instant)>,
    by_rr: HashMap<libp2p::request_response::OutboundRequestId, [u8; 16]>,
    last_onion_query: HashMap<PeerId, Instant>,
    mbox_cbor_peers: HashSet<PeerId>,
    expired_stores: Vec<ExpiredOnionStore>,
}

impl MailboxOnionMaps {
    fn sweep(&mut self) {
        let now = Instant::now();
        let mut expired_tokens = Vec::new();
        for (tok, (wait, at)) in &self.by_token {
            let ttl = match wait {
                MailboxOnionWait::Store { .. } => MAILBOX_ONION_STORE_WAIT_TTL,
                MailboxOnionWait::Challenge { .. } | MailboxOnionWait::Query { .. } => {
                    MAILBOX_ONION_QUERY_WAIT_TTL
                }
            };
            if now.duration_since(*at) >= ttl {
                expired_tokens.push(*tok);
            }
        }
        for tok in expired_tokens {
            if let Some((wait, _)) = self.by_token.remove(&tok) {
                if let MailboxOnionWait::Store {
                    handoff,
                    dest,
                    recipient,
                    env,
                    ..
                } = wait
                {
                    if self.expired_stores.len() < 4096 {
                        self.expired_stores.push(ExpiredOnionStore {
                            dest,
                            recipient,
                            env,
                            handoff,
                        });
                    }
                }
            }
        }
        let live: HashSet<[u8; 16]> = self.by_token.keys().copied().collect();
        self.by_rr.retain(|_, tok| live.contains(tok));
    }
}

fn mailbox_onion_maps() -> std::sync::MutexGuard<'static, MailboxOnionMaps> {
    static MAPS: OnceLock<Mutex<MailboxOnionMaps>> = OnceLock::new();
    if MAPS.get().is_none() {
        let _ = MAPS.set(Mutex::new(MailboxOnionMaps {
            by_token: HashMap::with_capacity(16),
            by_rr: HashMap::with_capacity(16),
            last_onion_query: HashMap::with_capacity(8),
            mbox_cbor_peers: HashSet::new(),
            expired_stores: Vec::new(),
        }));
    }
    MAPS.get()
        .expect("mailbox onion maps")
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

fn note_peer_mbox_cbor(peer: PeerId) {
    mailbox_onion_maps().mbox_cbor_peers.insert(peer);
}

fn peer_supports_mbox_cbor(peer: PeerId) -> bool {
    mailbox_onion_maps().mbox_cbor_peers.contains(&peer)
}

fn mailbox_onion_take_expired_stores() -> Vec<ExpiredOnionStore> {
    let mut g = mailbox_onion_maps();
    g.sweep();
    std::mem::take(&mut g.expired_stores)
}

fn mailbox_onion_bind_rr(id: libp2p::request_response::OutboundRequestId, token: [u8; 16]) {
    mailbox_onion_maps().by_rr.insert(id, token);
}

fn mailbox_onion_rr_token(id: &libp2p::request_response::OutboundRequestId) -> Option<[u8; 16]> {
    mailbox_onion_maps().by_rr.get(id).copied()
}

fn mailbox_onion_forget_rr(id: &libp2p::request_response::OutboundRequestId) {
    mailbox_onion_maps().by_rr.remove(id);
}

fn mailbox_onion_insert(token: [u8; 16], wait: MailboxOnionWait) {
    let mut g = mailbox_onion_maps();
    g.sweep();
    g.by_token.insert(token, (wait, Instant::now()));
}

fn mailbox_onion_take_token(token: &[u8; 16]) -> Option<MailboxOnionWait> {
    let mut g = mailbox_onion_maps();
    let (wait, _) = g.by_token.remove(token)?;
    g.by_rr.retain(|_, saved| saved != token);
    Some(wait)
}

fn mailbox_onion_take_rr(
    id: &libp2p::request_response::OutboundRequestId,
) -> Option<MailboxOnionWait> {
    let mut g = mailbox_onion_maps();
    let token = g.by_rr.remove(id)?;
    g.by_token.remove(&token).map(|(wait, _)| wait)
}

fn mailbox_onion_has_handoff(handoff: &Arc<ActiveHandoff>) -> bool {
    let mut g = mailbox_onion_maps();
    g.sweep();
    g.by_token.values().any(|(wait, _)| {
        matches!(wait, MailboxOnionWait::Store { handoff: Some(saved), .. } if Arc::ptr_eq(saved, handoff))
    })
}

fn mailbox_onion_inflight_stores(dest: PeerId) -> usize {
    let mut g = mailbox_onion_maps();
    g.sweep();
    g.by_token
        .values()
        .filter(|(wait, _)| matches!(wait, MailboxOnionWait::Store { dest: d, .. } if *d == dest))
        .count()
}

fn mailbox_onion_has_item_for_dest(dest: PeerId, recipient: PeerId, item_id: &str) -> bool {
    let mut g = mailbox_onion_maps();
    g.sweep();
    g.by_token.values().any(|(wait, _)| match wait {
        MailboxOnionWait::Store {
            dest: d,
            recipient: r,
            message_id,
            ..
        } => *d == dest && *r == recipient && resolve_outer_item_id(message_id) == item_id,
        _ => false,
    })
}

fn mailbox_onion_can_query(dest: PeerId) -> bool {
    let mut g = mailbox_onion_maps();
    g.sweep();
    if g.last_onion_query
        .get(&dest)
        .is_some_and(|t| t.elapsed() < MAILBOX_ONION_QUERY_COOLDOWN)
    {
        return false;
    }
    let already_pending = g.by_token.values().any(|(wait, _)| match wait {
        MailboxOnionWait::Challenge { dest: d } | MailboxOnionWait::Query { dest: d } => {
            *d == dest
        }
        _ => false,
    });
    !already_pending
}

fn mailbox_onion_mark_queried(dest: PeerId) {
    mailbox_onion_maps()
        .last_onion_query
        .insert(dest, Instant::now());
}

fn mailbox_onion_reset_query_cooldown(dest: PeerId) {
    mailbox_onion_maps().last_onion_query.remove(&dest);
}

fn onion_rt_set_keys(keys: HashMap<PeerId, [u8; 32]>, bootstraps: HashSet<PeerId>, local: PeerId) {
    if let Ok(mut g) = ONION_RT.lock() {
        let (relay_peers, traces, live_hops, mut path_by_dest, hop_addrs, trace_enabled, descs, mut guard) =
            match g.as_ref() {
                Some(rt) => (
                    rt.relay_peers.clone(),
                    rt.traces.clone(),
                    rt.live_hops.clone(),
                    rt.path_by_dest.clone(),
                    rt.hop_addrs.clone(),
                    rt.trace_enabled,
                    rt.descs.clone(),
                    rt.guard,
                ),
                None => (
                    HashSet::new(),
                    Vec::new(),
                    Vec::new(),
                    HashMap::new(),
                    HashMap::new(),
                    false,
                    HashMap::new(),
                    None,
                ),
            };
        if guard.is_some_and(|(p, _)| !keys.contains_key(&p)) {
            guard = None;
        }
        path_by_dest.retain(|_, (hops, _)| {
            hops.iter()
                .all(|(p, k)| bootstraps.contains(p) && keys.get(p) == Some(k))
        });
        *g = Some(OnionRuntime {
            keys,
            bootstraps,
            local,
            relay_peers,
            traces,
            live_hops,
            dirty: true,
            path_by_dest,
            hop_addrs,
            trace_enabled,
            descs,
            guard,
        });
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hop_policy(rt: &OnionRuntime) -> crate::onion::HopPolicy {
    let guard = rt.guard.and_then(|(p, at)| {
        if at.elapsed() < GUARD_TTL && rt.keys.contains_key(&p) {
            Some(p)
        } else {
            None
        }
    });
    let operators = rt
        .descs
        .iter()
        .map(|(p, d)| (*p, d.operator.clone()))
        .collect();
    crate::onion::HopPolicy { guard, operators }
}

fn path_is_v2(rt: &OnionRuntime, hops: &[(PeerId, [u8; 32])]) -> bool {
    let now = unix_now();
    hops.iter().all(|(p, k)| {
        rt.descs.get(p).is_some_and(|d| {
            d.pk == *k && onion_desc_fresh(d.epoch, d.not_after, now)
        })
    })
}

fn onion_rt_put_desc(pid: PeerId, desc: crate::onion::HopDesc) {
    if let Ok(mut g) = ONION_RT.lock() {
        if let Some(rt) = g.as_mut() {
            rt.descs.insert(pid, desc);
        }
    }
}

const ONION_PATH_TTL: Duration = Duration::from_secs(15 * 60);

/// Устойчивая цепочка к `dest` или новый `select_hops`, если кэш протух / entry офлайн.
fn onion_rt_hops_for(
    dest: PeerId,
    connected: impl Iterator<Item = PeerId>,
) -> Option<(Vec<(PeerId, [u8; 32])>, PeerId, bool)> {
    let connected_all: HashSet<PeerId> = connected.collect();
    let mut g = ONION_RT.lock().ok()?;
    let rt = g.as_mut()?;
    // Живой чат на bootstrap не прячем. Store/Query идут через onion_rt_mailbox_hops.
    if rt.bootstraps.contains(&dest) {
        return None;
    }
    let connected = direct_or_all_connected(&connected_all, rt);
    let guard_live = rt.guard.and_then(|(p, at)| {
        if at.elapsed() < GUARD_TTL && connected.contains(&p) && rt.keys.contains_key(&p) {
            Some(p)
        } else {
            None
        }
    });
    if let Some((hops, at)) = rt.path_by_dest.get(&dest) {
        let entry_live = hops.first().is_some_and(|(p, k)| {
            connected.contains(p) && rt.keys.get(p) == Some(k) && rt.bootstraps.contains(p)
        });
        let guard_ok = match guard_live {
            None => true,
            Some(g) => hops.first().is_some_and(|(p, _)| *p == g),
        };
        let keys_ok = hops
            .iter()
            .all(|(p, k)| rt.keys.get(p) == Some(k) && rt.bootstraps.contains(p));
        if entry_live && guard_ok && keys_ok && at.elapsed() < ONION_PATH_TTL {
            let v2 = path_is_v2(rt, hops);
            return Some((hops.clone(), rt.local, v2));
        }
    }
    let policy = hop_policy(rt);
    let hops = crate::onion::select_hops(
        connected.iter().copied(),
        &rt.bootstraps,
        &rt.keys,
        &rt.hop_addrs,
        &policy,
    );
    if hops.is_empty() {
        return None;
    }
    if guard_live.is_none() {
        rt.guard = Some((hops[0].0, Instant::now()));
    }
    let v2 = path_is_v2(rt, &hops);
    rt.path_by_dest
        .insert(dest, (hops.clone(), Instant::now()));
    Some((hops, rt.local, v2))
}

fn packet_may_use_onion(packet: &V1Packet) -> bool {
    match packet {
        V1Packet::Hello { .. } | V1Packet::Ack => true,
        V1Packet::Encrypted { ciphertext, .. } => ciphertext.len() <= 4096,
        _ => is_mailbox_onion_packet(packet),
    }
}

/// Путь к ящику-bootstrap: entry — другой живой hop с ключом, exit — сам ящик.
/// Если живой entry только он сам, onion нет (иначе клиент наберёт ящик напрямую).
fn onion_rt_mailbox_hops(
    dest: PeerId,
    connected: impl Iterator<Item = PeerId>,
) -> Option<(Vec<(PeerId, [u8; 32])>, PeerId)> {
    let connected: HashSet<PeerId> = connected.collect();
    let mut g = ONION_RT.lock().ok()?;
    let rt = g.as_mut()?;
    if !rt.bootstraps.contains(&dest) {
        return None;
    }
    let dest_pk = *rt.keys.get(&dest)?;
    let mut keys = rt.keys.clone();
    keys.remove(&dest);
    let entry_pool = direct_or_all_connected(&connected, rt);
    let entry_live = keys
        .keys()
        .any(|peer| rt.bootstraps.contains(peer) && entry_pool.contains(peer));
    if !entry_live {
        return None;
    }
    let mut policy = hop_policy(rt);
    if policy.guard == Some(dest) {
        policy.guard = None;
    }
    let mut hops = crate::onion::select_hops(
        entry_pool.iter().copied().filter(|peer| *peer != dest),
        &rt.bootstraps,
        &keys,
        &rt.hop_addrs,
        &policy,
    );
    if hops.is_empty() || hops[0].0 == dest {
        return None;
    }
    if hops.len() >= 3 {
        hops.pop();
    }
    if hops.last().is_some_and(|(peer, _)| *peer == dest) {
        return None;
    }
    hops.push((dest, dest_pk));
    if hops[0].0 == dest || !path_is_v2(rt, &hops) {
        return None;
    }
    Some((hops, rt.local))
}

/// Known bootstrap nodes reachable via 2+ hop mailbox onion (including directly connected ones,
/// so mailbox queries also hide the client behind a different entry hop when 2+ nodes are live).
fn onion_rt_mailbox_targets(
    connected: &HashSet<PeerId>,
    extra_bootstraps: &HashSet<PeerId>,
    local: PeerId,
) -> Vec<PeerId> {
    let mut candidates: HashSet<PeerId> = extra_bootstraps.clone();
    if let Ok(g) = ONION_RT.lock() {
        if let Some(rt) = g.as_ref() {
            candidates.extend(rt.bootstraps.iter().copied());
        }
    }
    candidates
        .into_iter()
        .filter(|pid| *pid != local)
        .filter(|pid| onion_rt_mailbox_hops(*pid, connected.iter().copied()).is_some())
        .collect()
}

fn bootstrap_addrs_by_peer(void_bootstraps: &[Multiaddr]) -> HashMap<PeerId, Vec<Multiaddr>> {
    let mut m: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
    for ma in void_bootstraps {
        if let Some(pid) = peer_id_from_multiaddr(ma) {
            m.entry(pid).or_default().push(ma.clone());
        }
    }
    m
}

fn onion_rt_set_hop_addrs(addrs: HashMap<PeerId, Vec<Multiaddr>>) {
    if let Ok(mut g) = ONION_RT.lock() {
        if let Some(rt) = g.as_mut() {
            rt.hop_addrs = addrs;
        }
    }
}

fn onion_rt_set_relay_peers(relay_peers: HashSet<PeerId>) {
    if let Ok(mut g) = ONION_RT.lock() {
        if let Some(rt) = g.as_mut() {
            rt.relay_peers = relay_peers;
        }
    }
}

fn onion_rt_is_relay_peer(peer: PeerId) -> bool {
    ONION_RT
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|rt| rt.relay_peers.contains(&peer)))
        .unwrap_or(false)
}

fn direct_or_all_connected(
    connected: &HashSet<PeerId>,
    rt: &OnionRuntime,
) -> HashSet<PeerId> {
    let direct: HashSet<PeerId> = connected
        .iter()
        .copied()
        .filter(|p| !rt.relay_peers.contains(p))
        .collect();
    let has_direct_entry = direct
        .iter()
        .any(|p| rt.bootstraps.contains(p) && rt.keys.contains_key(p));
    if has_direct_entry {
        direct
    } else {
        connected.clone()
    }
}

fn onion_rt_set_trace(enabled: bool) {
    if let Ok(mut g) = ONION_RT.lock() {
        if let Some(rt) = g.as_mut() {
            if rt.trace_enabled == enabled {
                return;
            }
            rt.trace_enabled = enabled;
            if !enabled {
                rt.traces.clear();
            }
            rt.dirty = true;
        }
    }
}

fn onion_rt_note(dir: &str, dest: PeerId, hops: &[PeerId]) {
    let item = OnionTraceItem {
        dir: dir.to_string(),
        dest: dest.to_string(),
        hops: hops.iter().map(ToString::to_string).collect(),
    };
    if let Ok(mut g) = ONION_RT.lock() {
        if let Some(rt) = g.as_mut() {
            if !rt.trace_enabled {
                return;
            }
            if rt.traces.last() == Some(&item) {
                return;
            }
            rt.traces.push(item);
            if rt.traces.len() > ONION_TRACE_CAP {
                let extra = rt.traces.len() - ONION_TRACE_CAP;
                rt.traces.drain(0..extra);
            }
            rt.dirty = true;
        }
    }
}

fn onion_rt_poll_ui(
    connected: impl Iterator<Item = PeerId>,
) -> Option<(Vec<String>, Vec<OnionTraceItem>)> {
    let connected_all: HashSet<PeerId> = connected.collect();
    let mut g = ONION_RT.lock().ok()?;
    let rt = g.as_mut()?;
    let connected = direct_or_all_connected(&connected_all, rt);
    let policy = hop_policy(rt);
    let hops = crate::onion::select_hops(
        connected.into_iter(),
        &rt.bootstraps,
        &rt.keys,
        &rt.hop_addrs,
        &policy,
    );
    let live: Vec<String> = hops.iter().map(|(p, _)| p.to_string()).collect();
    let live_changed = live != rt.live_hops;
    if !rt.dirty && !live_changed {
        return None;
    }
    rt.live_hops = live.clone();
    rt.dirty = false;
    let traces = if rt.trace_enabled {
        rt.traces.clone()
    } else {
        Vec::new()
    };
    Some((live, traces))
}

fn is_junk_addr(ma: &Multiaddr) -> bool {
    let ip = ma.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::Ip4(v4) => Some(std::net::IpAddr::V4(v4)),
        libp2p::multiaddr::Protocol::Ip6(v6) => Some(std::net::IpAddr::V6(v6)),
        _ => None,
    });
    let ip = match ip {
        Some(x) => x,
        None => return false,
    };
    match ip {
        std::net::IpAddr::V4(v4) => {
            if v4.is_loopback() || v4.is_unspecified() || v4.is_link_local() {
                return true;
            }
            let oct = v4.octets();
            // VirtualBox Host-Only
            if oct[0] == 192 && oct[1] == 168 && oct[2] == 56 {
                return true;
            }
            // Docker/Podman bridge'ы
            if oct[0] == 172 && (17..=25).contains(&oct[1]) {
                return true;
            }
            // Пользовательский список
            if let Ok(s) = std::env::var("VOID_SKIP_SUBNETS") {
                for part in s.split(',') {
                    if cidr_match_v4(part.trim(), v4) {
                        return true;
                    }
                }
            }
            false
        }
        std::net::IpAddr::V6(v6) => {
            v6.is_loopback() || v6.is_unspecified()
        }
    }
}

/// Минимальная проверка IPv4 против CIDR-маски `a.b.c.d/nn`.
fn cidr_match_v4(cidr: &str, ip: std::net::Ipv4Addr) -> bool {
    let (addr, bits) = match cidr.split_once('/') {
        Some((a, b)) => (a, b.parse::<u32>().ok()),
        None => return false,
    };
    let Some(bits) = bits else { return false };
    if bits > 32 {
        return false;
    }
    let Ok(net) = addr.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    if bits == 0 {
        return true;
    }
    let mask: u32 = !0u32 << (32 - bits);
    (u32::from(ip) & mask) == (u32::from(net) & mask)
}
fn kad_local_addrs_for_peer(
    kad: &mut kad::Behaviour<crate::kad_store::VoidKadStore>,
    target: PeerId,
) -> Option<Vec<Multiaddr>> {
    for bucket in kad.kbuckets() {
        for ent in bucket.iter() {
            if *ent.node.key.preimage() == target {
                let v: Vec<Multiaddr> = ent.node.value.iter().cloned().collect();
                if !v.is_empty() {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Все PeerId из **локальной** таблицы Kademlia (маршрутизация XOR, не «все люди в мире»).
fn kad_routing_peer_ids(kad: &mut kad::Behaviour<crate::kad_store::VoidKadStore>) -> Vec<PeerId> {
    let mut set: HashSet<PeerId> = HashSet::new();
    for bucket in kad.kbuckets() {
        for ent in bucket.iter() {
            set.insert(*ent.node.key.preimage());
        }
    }
    let mut v: Vec<PeerId> = set.into_iter().collect();
    v.sort_by_key(|p| p.to_string());
    v
}

/// Ключ DHT для регистрации/поиска VOID-клиента по PeerId.
fn peer_dht_record_key(peer_id: PeerId) -> kad::RecordKey {
    kad::RecordKey::new(&peer_id.to_bytes())
}

fn peer_id_from_dht_key(key: &kad::RecordKey) -> Option<PeerId> {
    PeerId::from_bytes(key.as_ref()).ok()
}

/// Объявляем себя провайдером своего PeerId в DHT, чтобы другие клиенты
/// находили нас через `get_providers`, а не только через XOR-близость.
fn publish_self_in_dht(kad: &mut kad::Behaviour<crate::kad_store::VoidKadStore>, local_peer_id: PeerId) {
    let key = peer_dht_record_key(local_peer_id);
    if let Err(e) = kad.start_providing(key) {
        debug!("DHT start_providing: {:?}", e);
    }
}

/// Протокол identify у VOID-клиента (см. `identify::Config::new` в `build_void_swarm`).
const VOID_IDENTIFY_PROTOCOL: &str = "/void/v1";

fn peer_advertises_void_chat(info: &identify::Info) -> bool {
    info.protocols
        .iter()
        .any(|p| p.as_ref() == "/void/chat/1.0.0")
}

/// VOID bootstrap-node использует тот же `/void/v1`, но agent `void-bootstrap-node/*`.
fn peer_is_bootstrap_agent(info: &identify::Info) -> bool {
    info.agent_version.starts_with("void-bootstrap-node")
}

fn peer_offers_relay_hop(info: &identify::Info) -> bool {
    info.protocols.iter().any(|p| {
        let s = p.as_ref();
        s.contains("circuit/relay") && s.contains("/hop") && !s.contains("/stop")
    })
}

fn peer_is_void_bootstrap(info: &identify::Info) -> bool {
    peer_is_bootstrap_agent(info) || peer_offers_relay_hop(info)
}

/// Адреса для listen через relay v2: `<relay>/p2p/<relay_id>/p2p-circuit`.
fn relay_circuit_listen_addrs(relay_addrs: &[Multiaddr]) -> Vec<Multiaddr> {
    let mut out = Vec::new();
    for addr in relay_addrs {
        if addr.to_string().contains("p2p-circuit") || addr_is_quic_v1(addr) || !addr_is_tcp(addr) {
            continue;
        }
        let mut a = addr.clone();
        a.push(libp2p::multiaddr::Protocol::P2pCircuit);
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// Адреса для dial через relay: `<relay>/p2p-circuit/p2p/<target>`.
fn relay_circuit_dial_addrs(relay_addrs: &[Multiaddr], target: PeerId) -> Vec<Multiaddr> {
    let mut out = Vec::new();
    for addr in relay_addrs {
        if addr.to_string().contains("p2p-circuit") {
            continue;
        }
        let mut a = addr.clone();
        a.push(libp2p::multiaddr::Protocol::P2pCircuit);
        a.push(libp2p::multiaddr::Protocol::P2p(target));
        if !out.contains(&a) {
            out.push(a);
        }
    }
    out
}

/// Адреса, по которым собеседник может набрать НАС через VOID relay.
fn our_circuit_dial_hints(
    local_peer_id: PeerId,
    void_bootstraps: &[Multiaddr],
    local_listen_addrs: &HashSet<Multiaddr>,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ma in local_listen_addrs {
        let s = ma.to_string();
        if !s.contains("p2p-circuit") {
            continue;
        }
        let mut dial = ma.clone();
        let has_self = dial.iter().any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(pid) if pid == local_peer_id));
        if !has_self {
            dial.push(libp2p::multiaddr::Protocol::P2p(local_peer_id));
        }
        let ds = dial.to_string();
        if !out.contains(&ds) {
            out.push(ds);
        }
    }
    for circuit in relay_circuit_dial_addrs(void_bootstraps, local_peer_id) {
        let s = circuit.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

fn send_dial_back_hint(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    peer: PeerId,
    local_peer_id: PeerId,
    void_bootstraps: &[Multiaddr],
    local_listen_addrs: &HashSet<Multiaddr>,
) {
    let circuit_addrs =
        our_circuit_dial_hints(local_peer_id, void_bootstraps, local_listen_addrs);
    if circuit_addrs.is_empty() {
        return;
    }
    let _ = rr_send(
        swarm,
        &peer,
        V1Packet::DialBack { circuit_addrs },
    );
}

fn bootstrap_peer_ids_from(void_bootstraps: &[Multiaddr]) -> HashSet<PeerId> {
    void_bootstraps
        .iter()
        .filter_map(|ma| peer_id_from_multiaddr(ma))
        .collect()
}

fn merge_bootstraps_into_swarm(
    _swarm: &mut libp2p::Swarm<ChatBehaviour>,
    void_bootstraps: &mut Vec<Multiaddr>,
    bootstrap_peer_ids: &mut HashSet<PeerId>,
    new_addrs: &[Multiaddr],
    replace_same_endpoint: bool,
) -> usize {
    let mut added = 0usize;
    for ma in new_addrs {
        let Some(ma) = canonicalize_bootstrap_ma(ma) else {
            continue;
        };
        let key = addr_endpoint_key(&ma);
        if !key.is_empty() && !key.ends_with("//") {
            if let Some(pos) = void_bootstraps
                .iter()
                .position(|old| addr_endpoint_key(old) == key)
            {
                // Gossip не подменяет PeerId на том же ip:port (В-2 eclipse).
                // Vault Reload может обновить адрес той же ноды.
                if replace_same_endpoint && void_bootstraps[pos] != ma {
                    void_bootstraps[pos] = ma;
                    added += 1;
                }
                continue;
            }
        }
        if !void_bootstraps.contains(&ma) {
            void_bootstraps.push(ma);
            added += 1;
        }
    }
    if added > 0 {
        void_bootstraps.sort_by(|a, b| a.to_string().cmp(&b.to_string()));
        void_bootstraps.dedup_by(|a, b| a == b);
        bootstrap_peer_ids.extend(bootstrap_peer_ids_from(void_bootstraps));
        // Не dial здесь: второй TCP к ноде (тот же host / другая нода)
        // рвёт HOP-стрим. Набор — через dial_missing_bootstraps после Hop.
    }
    added
}

fn bootstrap_gossip_strings(void_bootstraps: &[Multiaddr]) -> Vec<String> {
    void_bootstraps.iter().map(|a| a.to_string()).collect()
}

fn collect_onion_hints(
    keys: &HashMap<PeerId, [u8; 32]>,
    sigs: &HashMap<PeerId, Vec<u8>>,
    void_bootstraps: &[Multiaddr],
    descs: &HashMap<PeerId, crate::onion::HopDesc>,
) -> Vec<OnionHopHint> {
    keys.iter()
        .filter_map(|(pid, pk)| {
            let sig = sigs.get(pid)?;
            let desc = descs.get(pid).filter(|d| d.pk == *pk && !d.sig2.is_empty());
            Some(OnionHopHint {
                peer_id: pid.to_string(),
                pk_hex: crate::onion::hex32(pk),
                addrs: void_bootstraps
                    .iter()
                    .filter(|ma| peer_id_from_multiaddr(ma) == Some(*pid))
                    .map(|ma| ma.to_string())
                    .collect(),
                sig_hex: crate::onion::hex_bytes(sig),
                epoch: desc.map(|d| d.epoch).unwrap_or(0),
                not_after: desc.map(|d| d.not_after).unwrap_or(0),
                operator: desc.map(|d| d.operator.clone()).unwrap_or_default(),
                sig2_hex: desc
                    .map(|d| crate::onion::hex_bytes(&d.sig2))
                    .unwrap_or_default(),
            })
        })
        .take(32)
        .collect()
}

fn ingest_onion_hints(
    hints: &[OnionHopHint],
    onion_keys: &mut HashMap<PeerId, [u8; 32]>,
    onion_key_sigs: &mut HashMap<PeerId, Vec<u8>>,
    bootstrap_peer_ids: &mut HashSet<PeerId>,
    void_bootstraps: &mut Vec<Multiaddr>,
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_peer_id: PeerId,
    identified_onion_hops: &HashSet<PeerId>,
    onion_descs: &mut HashMap<PeerId, crate::onion::HopDesc>,
) -> usize {
    let mut added = 0usize;
    let mut extra_addrs: Vec<Multiaddr> = Vec::new();
    let now = unix_now();
    for hint in hints {
        let Ok(pid) = hint.peer_id.parse::<PeerId>() else {
            continue;
        };
        if pid == local_peer_id {
            continue;
        }
        let Some(pk) = crate::onion::parse_hex32(&hint.pk_hex) else {
            continue;
        };
        let Some(sig) = crate::onion::parse_hex_bytes(&hint.sig_hex) else {
            continue;
        };
        if !verify_onion_pk_sig(pid, &pk, &sig) {
            debug!(
                "VOID: gossip onion-ключ {} без подписи identity — игнор",
                &pid.to_string()[..8.min(pid.to_string().len())]
            );
            continue;
        }
        let sig2 = crate::onion::parse_hex_bytes(&hint.sig2_hex);
        let desc_ok = sig2.as_ref().is_some_and(|s| {
            onion_desc_fresh(hint.epoch, hint.not_after, now)
                && verify_onion_desc(pid, &pk, hint.epoch, hint.not_after, &hint.operator, s)
        });
        let prev_epoch = onion_descs.get(&pid).map(|d| d.epoch).unwrap_or(0);
        let higher = desc_ok && hint.epoch > prev_epoch;
        // Identify-ключ не перетираем gossip'ом v1. Больший epoch с подписью v2 — замена.
        if identified_onion_hops.contains(&pid) && !higher {
            continue;
        }
        if !higher {
            match onion_keys.get(&pid) {
                Some(old) if old != &pk => {
                    warn!(
                        "VOID: gossip onion-ключ {} не совпадает с уже известным — игнор",
                        &pid.to_string()[..8.min(pid.to_string().len())]
                    );
                    continue;
                }
                Some(_) => {}
                None => {
                    onion_keys.insert(pid, pk);
                    onion_key_sigs.insert(pid, sig);
                    added += 1;
                }
            }
        } else {
            onion_keys.insert(pid, pk);
            onion_key_sigs.insert(pid, sig);
            added += 1;
        }
        if desc_ok && hint.epoch >= prev_epoch {
            if let Some(sig2) = sig2 {
                let desc = crate::onion::HopDesc {
                    pk,
                    epoch: hint.epoch,
                    not_after: hint.not_after,
                    operator: hint.operator.clone(),
                    sig2,
                };
                onion_descs.insert(pid, desc.clone());
                onion_rt_put_desc(pid, desc);
            }
        }
        bootstrap_peer_ids.insert(pid);
        for s in &hint.addrs {
            if let Ok(mut ma) = s.parse::<Multiaddr>() {
                if is_junk_addr(&ma) || is_circuit_addr(&ma) {
                    continue;
                }
                if peer_id_from_multiaddr(&ma).is_none() {
                    ma.push(libp2p::multiaddr::Protocol::P2p(pid));
                }
                extra_addrs.push(ma);
            }
        }
    }
    if !extra_addrs.is_empty() {
        added += merge_bootstraps_into_swarm(
            swarm,
            void_bootstraps,
            bootstrap_peer_ids,
            &extra_addrs,
            false,
        );
    }
    added
}

/// Эпидемический обмен bootstrap-нодами: рассылаем список всем подключённым VOID-клиентам.
fn fanout_bootstrap_gossip(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_peer_id: PeerId,
    bootstrap_peer_ids: &HashSet<PeerId>,
    addrs: Vec<String>,
    onion_keys: Vec<OnionHopHint>,
    exclude: Option<PeerId>,
) {
    if addrs.is_empty() && onion_keys.is_empty() {
        return;
    }
    let targets: Vec<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| {
            *p != local_peer_id
                && exclude != Some(*p)
                && !bootstrap_peer_ids.contains(p)
        })
        .collect();
    for peer in targets {
        let _ = rr_send(
            swarm,
            &peer,
            V1Packet::BootstrapGossip {
                addrs: addrs.clone(),
                onion_keys: onion_keys.clone(),
            },
        );
    }
}

fn expand_dial_addrs(
    peer_id: PeerId,
    addrs: Vec<Multiaddr>,
    bootstrap_addrs: &[Multiaddr],
) -> Vec<Multiaddr> {
    let mut direct: Vec<Multiaddr> = Vec::new();
    for a in addrs.into_iter().filter(|a| !is_junk_addr(a)) {
        for v in expand_transport_variants(&a) {
            if !is_junk_addr(&v) && !direct.contains(&v) {
                direct.push(v);
            }
        }
    }
    // Prefer LAN, then TCP. Never dial QUIC in the same attempt as TCP:
    // libp2p concurrent-dial aborts the TCP session when QUIC "wins".
    direct = prefer_tcp_if_available(direct);
    // Два TCP на тот же host:port (vault + Identify) → concurrent dial → оба Closed.
    {
        let mut seen: HashSet<String> = HashSet::new();
        direct.retain(|a| {
            let s = a.to_string();
            let base = s.split("/p2p/").next().unwrap_or(&s);
            seen.insert(base.to_string())
        });
    }
    direct.sort_by_key(|a| if is_likely_lan_addr(a) { 0u8 } else { 1u8 });
    let _ = (peer_id, bootstrap_addrs);
    // Circuit только через dial_peer_live_circuits. Иначе LAN/best-effort
    // шлёт STOP на том же TCP, что и Reserve → NoReservation пачками и Hop…
    direct
}

fn is_likely_lan_addr(ma: &Multiaddr) -> bool {
    let ip = ma.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::Ip4(v4) => Some(v4),
        _ => None,
    });
    match ip {
        Some(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
        }
        None => false,
    }
}

fn is_circuit_addr(ma: &Multiaddr) -> bool {
    ma.iter()
        .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
}

/// PeerId hop'а сразу перед `/p2p-circuit`.
fn circuit_relay_peer(ma: &Multiaddr) -> Option<PeerId> {
    let mut prev = None;
    for p in ma.iter() {
        match p {
            libp2p::multiaddr::Protocol::P2p(pid) => prev = Some(pid),
            libp2p::multiaddr::Protocol::P2pCircuit => return prev,
            _ => {}
        }
    }
    None
}

fn circuit_via_known_relay(ma: &Multiaddr, bootstrap_ids: &HashSet<PeerId>) -> bool {
    circuit_relay_peer(ma).is_some_and(|r| bootstrap_ids.contains(&r))
}

/// Прямой TCP к VOID-ноде. Circuit `/p2p-circuit/p2p/<контакт>` идёт через тот же
/// host:port, но это сессия с чат-пиром, не с bootstrap.
fn is_direct_bootstrap_tcp(address: &Multiaddr, void_bootstraps: &[Multiaddr]) -> bool {
    if is_void_bootstrap_host(address) {
        return true;
    }
    if is_circuit_addr(address) || addr_is_quic_v1(address) || !addr_is_tcp(address) {
        return false;
    }
    let ep = addr_endpoint_key(address);
    if ep.is_empty() || ep.ends_with("//") {
        return false;
    }
    void_bootstraps.iter().any(|b| addr_endpoint_key(b) == ep)
}

fn is_void_bootstrap_host(ma: &Multiaddr) -> bool {
    if is_circuit_addr(ma) || addr_is_quic_v1(ma) || !addr_is_tcp(ma) {
        return false;
    }
    ma.iter().any(|p| match p {
        libp2p::multiaddr::Protocol::Ip4(ip) => ip.octets() == [147, 78, 64, 22],
        _ => false,
    })
}

fn void_node_tcp_addr() -> Multiaddr {
    "/ip4/147.78.64.22/tcp/4001"
        .parse()
        .expect("static void node tcp")
}

fn connected_point_remote_tcp(
    endpoint: &libp2p::core::ConnectedPoint,
) -> Option<&Multiaddr> {
    match endpoint {
        libp2p::core::ConnectedPoint::Dialer { address, .. } => Some(address),
        libp2p::core::ConnectedPoint::Listener { send_back_addr, .. } => Some(send_back_addr),
    }
}

fn connected_point_is_circuit(endpoint: &libp2p::core::ConnectedPoint) -> bool {
    match endpoint {
        libp2p::core::ConnectedPoint::Dialer { address, .. } => is_circuit_addr(address),
        libp2p::core::ConnectedPoint::Listener {
            local_addr,
            send_back_addr,
            ..
        } => is_circuit_addr(local_addr) || is_circuit_addr(send_back_addr),
    }
}

/// Адрес чат-контакта, по которому безопасно redial (LAN / circuit).
/// Публичные ephemeral NAT listen (Identify / Listener) — яд: dial к ним
/// висит и через NotDialing блокирует набор Windows↔Mac.
fn is_usable_contact_redial_addr(ma: &Multiaddr) -> bool {
    !is_junk_addr(ma) && (is_circuit_addr(ma) || is_likely_lan_addr(ma))
}

fn normalize_peer_addr(mut addr: Multiaddr, peer_id: PeerId) -> Multiaddr {
    if !addr
        .iter()
        .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2p(_)))
    {
        addr.push(libp2p::multiaddr::Protocol::P2p(peer_id));
    }
    addr
}

fn strip_p2p_protocols(ma: Multiaddr) -> Multiaddr {
    ma.into_iter()
        .filter(|p| !matches!(p, libp2p::multiaddr::Protocol::P2p(_)))
        .collect()
}

#[derive(Default)]
struct BootstrapEpGate {
    inflight: HashSet<String>,
    inflight_at: HashMap<String, Instant>,
    live: HashSet<String>,
    cooldown_until: HashMap<String, Instant>,
}

fn bootstrap_ep_gate() -> std::sync::MutexGuard<'static, BootstrapEpGate> {
    static G: std::sync::OnceLock<std::sync::Mutex<BootstrapEpGate>> = std::sync::OnceLock::new();
    G.get_or_init(|| std::sync::Mutex::new(BootstrapEpGate::default()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn bootstrap_ep_mark_live(addr: &Multiaddr, live: bool) {
    if is_circuit_addr(addr) {
        return;
    }
    let key = addr_endpoint_key(addr);
    if key.is_empty() || key.ends_with("//") {
        return;
    }
    let mut g = bootstrap_ep_gate();
    g.inflight.remove(&key);
    g.inflight_at.remove(&key);
    if live {
        g.live.insert(key.clone());
        g.cooldown_until.remove(&key);
    } else {
        g.live.remove(&key);
        g.cooldown_until
            .insert(key, Instant::now() + Duration::from_secs(2));
    }
}

fn bootstrap_ep_expire_stale() {
    let mut g = bootstrap_ep_gate();
    let now = Instant::now();
    let stale: Vec<String> = g
        .inflight_at
        .iter()
        .filter(|(_, at)| now.saturating_duration_since(**at) >= Duration::from_secs(8))
        .map(|(k, _)| k.clone())
        .collect();
    for k in stale {
        g.inflight.remove(&k);
        g.inflight_at.remove(&k);
        g.cooldown_until
            .insert(k, now + Duration::from_secs(2));
    }
}

/// Ровно один исходящий TCP на host:port. Без /p2p/ в dial: неверный PeerId
/// в vault (старый ключ ноды / PeerId контакта) иначе рвёт yamux сразу после Noise.
fn dial_bootstrap_direct(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    peer_id: PeerId,
    addrs: Vec<Multiaddr>,
) {
    if peer_id != *swarm.local_peer_id() && swarm.is_connected(&peer_id) {
        return;
    }
    bootstrap_ep_expire_stale();
    let Some(ma) = addrs.iter().find_map(bootstrap_tcp_dial_addr) else {
        return;
    };
    if is_junk_addr(&ma) || !addr_is_tcp(&ma) || addr_is_quic_v1(&ma) || is_circuit_addr(&ma) {
        return;
    }
    let key = addr_endpoint_key(&ma);
    {
        let mut g = bootstrap_ep_gate();
        // Пропускаем этот же host:port, если он уже живой или в полёте.
        // Другие ноды (2-я, 3-я для onion) НЕ блокируем, пока жива 147.78.64.22.
        if g.live.contains(&key) || g.inflight.contains(&key) {
            return;
        }
        if g.cooldown_until
            .get(&key)
            .is_some_and(|until| Instant::now() < *until)
        {
            return;
        }
        g.inflight.insert(key.clone());
        g.inflight_at.insert(key.clone(), Instant::now());
    }
    info!("bootstrap TCP (без проверки /p2p/) → {}", ma);
    let opts = DialOpts::unknown_peer_id()
        .address(ma)
        .allocate_new_port()
        .build();
    if let Err(e) = swarm.dial(opts) {
        let mut g = bootstrap_ep_gate();
        g.inflight.remove(&key);
        g.inflight_at.remove(&key);
        let s = format!("{:?}", e);
        if !s.contains("Condition") {
            warn!("bootstrap dial {}: {:?}", key, e);
        }
    }
}

fn swarm_has_bootstrap_tcp(
    swarm: &libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
) -> bool {
    swarm
        .connected_peers()
        .any(|p| bootstrap_peer_ids.contains(p))
}

fn ensure_void_node_dial(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
) {
    if swarm_has_bootstrap_tcp(swarm, bootstrap_peer_ids) {
        return;
    }
    // После обрыва TCP флаг live часто остаётся → набор ноды стопорится
    // навсегда, UI «нет связи с bootstrap».
    {
        let mut g = bootstrap_ep_gate();
        g.live.retain(|k| !k.starts_with("147.78.64.22/"));
    }
    dial_bootstrap_direct(swarm, *swarm.local_peer_id(), vec![void_node_tcp_addr()]);
}

fn circuit_fail_at() -> std::sync::MutexGuard<'static, HashMap<PeerId, Instant>> {
    static G: std::sync::OnceLock<std::sync::Mutex<HashMap<PeerId, Instant>>> =
        std::sync::OnceLock::new();
    G.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn note_circuit_fail(peer: PeerId) {
    circuit_fail_at().insert(peer, Instant::now());
}

fn circuit_recently_failed(peer: &PeerId) -> bool {
    circuit_fail_at()
        .get(peer)
        .is_some_and(|t| t.elapsed() < Duration::from_secs(45))
}

fn hop_ok_at() -> std::sync::MutexGuard<'static, Option<Instant>> {
    static G: std::sync::OnceLock<std::sync::Mutex<Option<Instant>>> = std::sync::OnceLock::new();
    G.get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn note_hop_ok() {
    let mut g = hop_ok_at();
    if g.is_none() {
        *g = Some(Instant::now());
    }
}

fn hop_ok_settled() -> bool {
    hop_ok_at().is_some_and(|t| t.elapsed() >= Duration::from_secs(8))
}

fn dial_peer_best_effort(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    peer_id: PeerId,
    addrs: Vec<Multiaddr>,
    bootstrap_addrs: &[Multiaddr],
) {
    dial_peer_with_condition(
        swarm,
        peer_id,
        addrs,
        bootstrap_addrs,
        libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing,
        false,
    );
}

/// Circuit через VOID bootstrap-relay (без прямых NAT-адресов).
/// Живые relay первыми, затем остальные из списка: резервация пира может
/// быть на другой ноде, чем та, к которой мы сейчас подключены — иначе
/// Windows↔Mac «в разных сетях» через VOID не сходятся.
fn dial_peer_live_circuits(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    peer_id: PeerId,
    bootstrap_addrs: &[Multiaddr],
    force: bool,
) {
    // Circuit-dial к контакту идёт через тот же TCP к ноде, что и Reserve.
    // До Hop Ack это второй dial на bootstrap → yamux рвёт HOP-стрим, UI
    // вечно на «Hop…», контакты 0. Резервация получателя нужна, чтобы нас
    // приняли; наша — чтобы этот dial не убил listen_on.
    if !hop_ok_settled() {
        return;
    }
    if circuit_recently_failed(&peer_id) {
        return;
    }
    let condition = if force {
        libp2p::swarm::dial_opts::PeerCondition::Always
    } else {
        libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing
    };
    dial_peer_with_condition(swarm, peer_id, Vec::new(), bootstrap_addrs, condition, true);
}

fn dial_peer_with_condition(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    peer_id: PeerId,
    addrs: Vec<Multiaddr>,
    bootstrap_addrs: &[Multiaddr],
    condition: libp2p::swarm::dial_opts::PeerCondition,
    circuits_only: bool,
) {
    // Живые bootstrap/relay первыми — быстрее; cold тоже нужны: пир мог
    // зарезервировать circuit на другой VOID-ноде.
    let mut live_boot = Vec::new();
    let mut cold_boot = Vec::new();
    {
        let live_eps = bootstrap_ep_gate().live.clone();
        for ma in bootstrap_addrs {
            let k = addr_endpoint_key(ma);
            if live_eps.contains(&k) {
                live_boot.push(ma.clone());
            } else {
                cold_boot.push(ma.clone());
            }
        }
    }
    if circuits_only && live_boot.is_empty() && cold_boot.is_empty() {
        debug!(
            "dial skip {} — нет bootstrap для circuit",
            &peer_id.to_string()[..8.min(peer_id.to_string().len())]
        );
        return;
    }
    // Без хотя бы одного живого bootstrap VOID-сеть ещё не поднята —
    // cold-only circuit часто бесполезен и только занимает NotDialing.
    // Но если live есть — обязательно пробуем и cold (другая нода пира).
    if circuits_only && live_boot.is_empty() {
        debug!(
            "dial skip {} — нет живого bootstrap (VOID offline)",
            &peer_id.to_string()[..8.min(peer_id.to_string().len())]
        );
        return;
    }
    // Circuit только через уже живой relay, один адрес. Cold + пачка
    // multiaddr → несколько STOP на том же HOP-conn → NoReservation спам
    // и ConnectionReset ноды.
    let boot = live_boot;
    let clean = if circuits_only {
        boot.iter()
            .find(|ma| addr_is_tcp(ma) && !addr_is_quic_v1(ma) && !is_circuit_addr(ma))
            .and_then(|relay_ma| {
                relay_circuit_dial_addrs(std::slice::from_ref(relay_ma), peer_id)
                    .into_iter()
                    .next()
            })
            .into_iter()
            .collect::<Vec<_>>()
    } else {
        expand_dial_addrs(peer_id, addrs, &boot)
    };
    if clean.is_empty() && circuits_only {
        return;
    }
    let opts = if clean.is_empty() {
        DialOpts::peer_id(peer_id)
            .condition(condition)
            .allocate_new_port()
            .build()
    } else {
        DialOpts::peer_id(peer_id)
            .condition(condition)
            .addresses(clean)
            .allocate_new_port()
            .build()
    };
    if let Err(e) = swarm.dial(opts) {
        let s = format!("{:?}", e);
        if !s.contains("Condition") {
            debug!(
                "dial {}: {:?}",
                &peer_id.to_string()[..8.min(peer_id.to_string().len())],
                e
            );
        }
    }
}

/// Запоминаем контакт для периодического dial (даже без известных multiaddr —
/// хватит p2p-circuit через живой bootstrap).
fn watch_contact_peer(
    reconnect_targets: &mut HashMap<PeerId, Vec<Multiaddr>>,
    peer_id: PeerId,
    bootstrap_peer_ids: &HashSet<PeerId>,
    local_peer_id: PeerId,
) {
    if peer_id == local_peer_id || bootstrap_peer_ids.contains(&peer_id) {
        return;
    }
    reconnect_targets.entry(peer_id).or_default();
}

/// Dial vault contacts that are not live yet (direct + bootstrap circuit).
fn dial_unconnected_contacts(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    reconnect_targets: &HashMap<PeerId, Vec<Multiaddr>>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    contact_dial_at: &mut HashMap<PeerId, Instant>,
    min_interval: Duration,
    hop_ready: bool,
) {
    let connected: HashSet<PeerId> = swarm.connected_peers().copied().collect();
    let boot_live = bootstrap_peer_ids.iter().any(|b| connected.contains(b));
    let now = Instant::now();
    for (pid, addrs) in reconnect_targets {
        if bootstrap_peer_ids.contains(pid) || connected.contains(pid) {
            continue;
        }
        if contact_dial_at
            .get(pid)
            .is_some_and(|t| now.duration_since(*t) < min_interval)
        {
            continue;
        }
        // До подтверждённого и устоявшегося Hop circuit dial ниже не делает
        // сетевой попытки. Не тратим cooldown вхолостую, иначе контакты
        // остаются «не в сети» ещё min_interval после готовности Hop.
        let mut dial_attempted = false;
        if boot_live && hop_ready && hop_ok_settled() {
            dial_peer_live_circuits(swarm, *pid, void_bootstraps, false);
            dial_attempted = true;
        }
        // LAN/mDNS (без public ephemeral) — вторым заходом.
        let lan: Vec<Multiaddr> = addrs
            .iter()
            .filter(|a| is_usable_contact_redial_addr(a) && !is_circuit_addr(a))
            .cloned()
            .collect();
        if !lan.is_empty() {
            dial_peer_best_effort(swarm, *pid, lan, void_bootstraps);
            dial_attempted = true;
        }
        if dial_attempted {
            contact_dial_at.insert(*pid, now);
        }
    }
}

/// Circuit listen addr for a live bootstrap: `/ip4/…/tcp/…/p2p/<relay>/p2p-circuit`.
/// `hop_addrs` — proven TCP dialer endpoint (ConnectionEstablished). Vault/reconnect — запас.
fn hop_circuit_listen_addr(
    relay_pid: PeerId,
    hop_addrs: &HashMap<PeerId, Multiaddr>,
    void_bootstraps: &[Multiaddr],
    reconnect_targets: &HashMap<PeerId, Vec<Multiaddr>>,
) -> Option<Multiaddr> {
    let mut candidates: Vec<Multiaddr> = Vec::new();
    if let Some(a) = hop_addrs.get(&relay_pid) {
        candidates.push(a.clone());
    }
    if let Some(extra) = reconnect_targets.get(&relay_pid) {
        candidates.extend(extra.iter().cloned());
    }
    for ma in void_bootstraps {
        if peer_id_from_multiaddr(ma) == Some(relay_pid) {
            candidates.push(ma.clone());
            continue;
        }
        if hop_addrs.get(&relay_pid).is_some_and(|e| addr_endpoint_key(e) == addr_endpoint_key(ma))
            || reconnect_targets.get(&relay_pid).is_some_and(|list| {
                list.iter()
                    .any(|e| addr_endpoint_key(e) == addr_endpoint_key(ma))
            })
        {
            candidates.push(ma.clone());
        }
    }
    for raw in &candidates {
        if addr_is_quic_v1(raw) || is_circuit_addr(raw) || is_junk_addr(raw) || !addr_is_tcp(raw) {
            continue;
        }
        let a = normalize_peer_addr(strip_p2p_protocols(raw.clone()), relay_pid);
        if let Some(ma) = relay_circuit_listen_addrs(std::slice::from_ref(&a))
            .into_iter()
            .next()
        {
            return Some(ma);
        }
    }
    None
}

fn circuit_listen_relays(swarm: &libp2p::Swarm<ChatBehaviour>) -> Vec<(PeerId, Multiaddr)> {
    swarm
        .listeners()
        .chain(swarm.external_addresses())
        .filter_map(|a| relay_peer_id_from_circuit_addr(a).map(|p| (p, a.clone())))
        .collect()
}

/// listen_on(/p2p-circuit) for each live bootstrap that has no confirmed Hop yet.
/// One listener per relay: a second listen_on opens another HOP stream and the
/// relay client drops Reserve at capacity 10 → UI stays «нет Hop».
fn ensure_bootstrap_relay_listens(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    reconnect_targets: &HashMap<PeerId, Vec<Multiaddr>>,
    hop_addrs: &HashMap<PeerId, Multiaddr>,
    relay_circuit_reserved: &HashSet<PeerId>,
    relay_listen_attempt_at: &mut HashMap<PeerId, Instant>,
    relay_hop_pending: &mut HashSet<PeerId>,
    relay_hop_listeners: &mut HashMap<PeerId, ListenerId>,
    min_retry: Duration,
    event_tx: Option<&mpsc::Sender<NetworkEvent>>,
) {
    let now = Instant::now();
    for &relay_pid in bootstrap_peer_ids {
        if !swarm.is_connected(&relay_pid) {
            relay_hop_pending.remove(&relay_pid);
            relay_listen_attempt_at.remove(&relay_pid);
            continue;
        }
        if relay_circuit_reserved.contains(&relay_pid) {
            relay_hop_pending.remove(&relay_pid);
            continue;
        }
        // Один listen_on на это TCP. Повтор каждые 3 с рвал рабочий Reserve
        // на ноде: Ack не доходил, UI вечно «Hop…».
        if relay_hop_listeners.contains_key(&relay_pid)
            || relay_hop_pending.contains(&relay_pid)
            || relay_listen_attempt_at.contains_key(&relay_pid)
            {
                continue;
        }
        if relay_listen_attempt_at
            .get(&relay_pid)
            .is_some_and(|t| now.duration_since(*t) < min_retry)
        {
            continue;
        }
        let Some(ma) = hop_circuit_listen_addr(
            relay_pid,
            hop_addrs,
            void_bootstraps,
            reconnect_targets,
        )
        else {
            debug!(
                "📡 relay Hop: нет multiaddr для {} — пропуск",
                &relay_pid.to_string()[..8.min(relay_pid.to_string().len())]
            );
            if let Some(tx) = event_tx {
                let _ = tx.try_send(NetworkEvent::Status(format!(
                    "⚠ Hop: нет адреса bootstrap {} в vault",
                    &relay_pid.to_string()[..8.min(relay_pid.to_string().len())]
                )));
            }
            continue;
        };
        relay_listen_attempt_at.insert(relay_pid, now);
        match swarm.listen_on(ma.clone()) {
            Ok(lid) => {
                relay_hop_listeners.insert(relay_pid, lid);
                relay_hop_pending.insert(relay_pid);
                info!("relay Hop listen → {}", ma);
                if let Some(tx) = event_tx {
                    let _ = tx.try_send(NetworkEvent::RelayHopPending { relay: relay_pid });
                    let _ = tx.try_send(NetworkEvent::Status(format!(
                        "📡 Запрос Hop на {}…",
                        &relay_pid.to_string()[..8.min(relay_pid.to_string().len())]
                    )));
                }
            }
            Err(e) => {
                warn!("Hop listen {}: {:?}", ma, e);
                if let Some(tx) = event_tx {
                    let _ = tx.try_send(NetworkEvent::Status(format!(
                        "⚠ Hop listen не стартовал на {} — проверьте bootstrap multiaddr (/ip4/…/p2p/…)",
                        &relay_pid.to_string()[..8.min(relay_pid.to_string().len())]
                    )));
                }
            }
        }
    }
}

fn relay_peer_id_from_circuit_addr(addr: &Multiaddr) -> Option<PeerId> {
    let s = addr.to_string();
    if !s.contains("p2p-circuit") {
        return None;
    }
    // …/p2p/<relay>/p2p-circuit[/p2p/<self>]
    let mut last_before_circuit: Option<PeerId> = None;
    for p in addr.iter() {
        match p {
            libp2p::multiaddr::Protocol::P2pCircuit => break,
            libp2p::multiaddr::Protocol::P2p(pid) => last_before_circuit = Some(pid),
            _ => {}
        }
    }
    last_before_circuit
}

fn emit_hop_ready(event_tx: &mpsc::Sender<NetworkEvent>, relay: PeerId, addr: Option<Multiaddr>) {
    note_hop_ok();
    if let Some(a) = addr {
        let _ = event_tx.try_send(NetworkEvent::NewListenAddr(a));
    }
    let _ = event_tx.try_send(NetworkEvent::RelayHopReady { relay });
    let _ = event_tx.try_send(NetworkEvent::Status("СВЯЗЬ ЧЕРЕЗ RELAY — Hop OK".into()));
}

/// listen_on уже ушёл, нода в логах приняла Reserve, а Ack/NewListenAddr
/// часто не доходят до UI. Не ждём hop_tick: chunk_tick 20 мс не голодает.
fn promote_pending_hop_if_due(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    bootstrap_hop_addr: &HashMap<PeerId, Multiaddr>,
    relay_circuit_reserved: &mut HashSet<PeerId>,
    relay_hop_pending: &mut HashSet<PeerId>,
    hop_listen_after: &mut HashMap<PeerId, Instant>,
    relay_listen_attempt_at: &HashMap<PeerId, Instant>,
    event_tx: &mpsc::Sender<NetworkEvent>,
) {
    let pending_now: Vec<PeerId> = relay_hop_pending.iter().copied().collect();
    if pending_now.is_empty() {
        return;
    }
    let live_boot = bootstrap_peer_ids
        .iter()
        .copied()
        .find(|b| swarm.is_connected(b));
    for relay in pending_now {
        if relay_circuit_reserved.contains(&relay) {
            relay_hop_pending.remove(&relay);
            continue;
        }
        let waited = relay_listen_attempt_at
            .get(&relay)
            .map(|t| t.elapsed())
            .unwrap_or(Duration::from_secs(30));
        if waited < Duration::from_secs(2) {
            continue;
        }
        let ready_id = if swarm.is_connected(&relay) {
            relay
        } else if let Some(b) = live_boot {
            b
        } else {
            continue;
        };
        relay_circuit_reserved.insert(ready_id);
        relay_hop_pending.remove(&relay);
        hop_listen_after.remove(&relay);
        hop_listen_after.remove(&ready_id);
        if let Some(base) = bootstrap_hop_addr.get(&ready_id) {
            let kad_addr = normalize_peer_addr(base.clone(), ready_id);
            swarm.behaviour_mut().kad.add_address(&ready_id, kad_addr);
        }
        let addr = circuit_listen_relays(swarm)
            .into_iter()
            .find(|(p, _)| *p == ready_id)
            .map(|(_, a)| a);
        info!(
            "Hop OK (listen_on + {}s)",
            waited.as_secs()
        );
        emit_hop_ready(event_tx, ready_id, addr);
    }
}

/// Force circuit + LAN redial after zombie / RR failure.
fn redial_contact_hard(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    peer: PeerId,
    reconnect_targets: &HashMap<PeerId, Vec<Multiaddr>>,
    void_bootstraps: &[Multiaddr],
) {
    dial_peer_live_circuits(swarm, peer, void_bootstraps, false);
    if let Some(addrs) = reconnect_targets.get(&peer) {
        let lan: Vec<Multiaddr> = addrs
            .iter()
            .filter(|a| is_usable_contact_redial_addr(a) && !is_circuit_addr(a))
            .cloned()
            .collect();
        if !lan.is_empty() {
            dial_peer_with_condition(
                swarm,
                peer,
                lan,
                void_bootstraps,
                libp2p::swarm::dial_opts::PeerCondition::DisconnectedAndNotDialing,
                false,
            );
        }
    }
}

#[cfg_attr(not(feature = "egui-ui"), allow(dead_code))]
pub(crate) enum NetworkEvent {
    NewListenAddr(Multiaddr),
    MdnsDiscovered(PeerId, Multiaddr),
    MdnsExpired(PeerId),
    Connected(PeerId),
    Disconnected(PeerId),
    ChatMessage(ChatMessage),
    /// Входящая синхронизация группы от участника.
    GroupSync {
        from: PeerId,
        group_id: String,
        group_name: String,
        creator_id: String,
        members: Vec<crate::group::GroupMember>,
        version: u64,
        sig: Vec<u8>,
        creator_pubkey_pb: Vec<u8>,
        mls: bool,
    },
    GroupLeave {
        from: PeerId,
        group_id: String,
        peer_id: String,
    },
    GroupDelete {
        from: PeerId,
        group_id: String,
    },
    /// Кадр MLS-группы (Welcome, Commit или письмо).
    GroupMls {
        #[allow(dead_code)]
        from: PeerId,
        group_id: String,
        #[allow(dead_code)]
        epoch: u64,
        body: Vec<u8>,
    },
    /// Key package для вступления в MLS-группу.
    MlsKeyPackage {
        from: PeerId,
        group_id: String,
        body: Vec<u8>,
    },
    Status(String),
    PublicIpConfirmed(String),
    /// Снимок PeerId в локальной таблице Kademlia (для UI «узлы сети»).
    DhtRoutingPeers { total: usize, lines: Vec<String> },
    /// Отправка пиру упала с DialFailure — UI должен сделать DHT-lookup и retry.
    SendFailedDial(PeerId),
    /// Отправка упала с `UnsupportedProtocols`: пир не поддерживает
    /// `/void/chat/1.0.0`. Он НЕ собеседник (это bootstrap/relay/чужая версия
    /// VOID). UI должен удалить его из контактов и не ретраить.
    SendFailedUnsupported(PeerId),
    /// Identify подтвердил, что пир не объявляет `/void/chat/1.0.0`.
    /// UI должен пометить его как DHT-узел и вычистить из `known_peers`.
    PeerIsNotVoidChat(PeerId),
    /// Мы только что узнали рабочий адрес пира (после успешного dial / Identify
    /// / входящего коннекта). UI сохранит его в `contact_addrs` — тогда после
    /// рестарта связь с этим контактом поднимется сама.
    PeerAddress(PeerId, Multiaddr),
    /// Новые bootstrap-ноды узнаны из сети — сохранить в vault.
    BootstrapsLearned(Vec<String>),
    /// Прямой TCP к VOID-ноде (не circuit к контакту). UI считает bootstrap, не контакт.
    BootstrapSession { peer: PeerId, up: bool },
    /// Hop ReservationReqAccepted — мы реально reachable через VOID relay.
    RelayHopReady { relay: PeerId },
    /// listen_on(…/p2p-circuit) отправлен, ждём Ack.
    RelayHopPending { relay: PeerId },
    /// Circuit listener закрыт / резервация сброшена.
    RelayHopLost { relay: PeerId },
    /// Текущий onion-маршрут и последние проходы пакетов (UI «Настройки»).
    OnionRoutes {
        hops: Vec<String>,
        traces: Vec<OnionTraceItem>,
    },
    /// Получен Response (Ack) на ранее отправленное сообщение — доставка подтверждена.
    MessageDelivered { peer: PeerId, message_id: String },
    /// Собеседник прочитал наши сообщения.
    MessageRead { peer: PeerId, message_ids: Vec<String> },
    /// Read receipt ушёл в сеть (локально помечаем, что повтор не нужен).
    ReadReceiptSent { peer: PeerId, message_ids: Vec<String> },
    /// Сообщение буферизовано до E2EE-хендшейка — UI не должен торопиться с таймаутом.
    MessageAwaitingSession(PeerId),
    /// Зашифрованный пакет чата реально ушёл в сеть (не только в буфер).
    MessageOnWire { peer: PeerId, message_id: String },
    /// Офлайн-почта из DHT (зашифрованные конверты для локальной расшифровки).
    OfflineMailbox(Vec<OfflineEnvelope>),
    /// Публичный X25519 ключ пира (Hello / DHT prekey).
    PeerPrekey { peer: PeerId, public_key: [u8; 32] },
    /// Офлайн-почта опубликована в DHT.
    OfflineMailboxPublished,
    /// Секреты очереди контакта изменились — записать в vault.
    ContactQueueUpdated {
        peer: PeerId,
        record: crate::queue_mail::ContactQueueRecord,
    },
    /// Отправка файла отложена — нет E2EE-сессии с пиром.
    FileSendDeferred {
        recipient: PeerId,
        path: String,
        kind: file_transfer::FileKind,
    },
    /// Голосовое сообщение отложено — нет E2EE-сессии.
    VoiceSendDeferred {
        recipient: PeerId,
        path: String,
        duration_secs: f32,
        message_id: String,
        transfer_id: [u8; 16],
    },
    // ─── Файловый sub-протокол ──────────────────────────────────────────────
    /// Входящее предложение файла — пользователь должен принять или отклонить.
    FileOffer {
        transfer_id: [u8; 16],
        from: PeerId,
        filename: String,
        total_size: u64,
        kind: file_transfer::FileKind,
    },
    /// Обновление прогресса передачи.
    FileProgress {
        transfer_id: [u8; 16],
        sent_chunks: u32,
        total_chunks: u32,
        filename: String,
        total_size: u64,
        is_outgoing: bool,
        peer: PeerId,
        kind: file_transfer::FileKind,
    },
    /// Передача завершена.
    FileComplete {
        transfer_id: [u8; 16],
        filename: String,
        saved_to: String,
        is_outgoing: bool,
        #[allow(dead_code)]
        peer: PeerId,
    },
    /// Передача прервана или ошибка.
    FileError {
        transfer_id: [u8; 16],
        reason: String,
    },
    /// Пир просит прислать файл ещё раз (его локальная копия удалена).
    FileResendRequest {
        from: PeerId,
        transfer_id: [u8; 16],
    },
    /// Атомарность голосового: получатель подтвердил (или отверг) целостность
    /// собранного файла. Только по `ok: true` отправитель может показать
    /// голосовое сообщение в чате как реально доставленное.
    VoiceAck {
        peer: PeerId,
        transfer_id: [u8; 16],
        ok: bool,
    },
}

/// Одна машина состояний для приёма чанков (E2EE `/void/chat` и устаревший plain `Chunk` по `/void/file`).
/// Возвращает `Some((transfer_id, ok))`, если голосовой файл только что дособрался
/// (успешно или с провалом целостности/записи) — вызывающий код обязан отправить
/// `voice_ack` отправителю, иначе тот никогда не узнает, что доставка атомарно
/// завершилась (или провалилась), и не покажет/не повторит голосовое.
async fn apply_incoming_file_chunk(
    transfer_id: [u8; 16],
    chunk_index: u32,
    data: Vec<u8>,
    peer: PeerId,
    now: &str,
    incoming_transfers: &mut HashMap<[u8; 16], file_transfer::IncomingTransfer>,
    event_tx: &mpsc::Sender<NetworkEvent>,
    file_cache_key: &[u8; 32],
) -> Option<([u8; 16], bool)> {
    let done = if let Some(inc) = incoming_transfers.get_mut(&transfer_id) {
        inc.receive_chunk(chunk_index, data)
    } else {
        crate::voice::voice_log(&format!(
            "chunk orphan {} idx={chunk_index} from {}",
            transfer_id_to_hex(&transfer_id),
            &peer.to_string()[..8]
        ));
        false
    };

    let mut voice_outcome: Option<([u8; 16], bool)> = None;
    if let Some(inc) = incoming_transfers.get(&transfer_id) {
        let recv = inc.received_count;
        let total = inc.total_chunks;
        let fname = inc.filename.clone();
        let sz = inc.total_size;
        let fkind = inc.kind;
        let _ = event_tx
            .send(NetworkEvent::FileProgress {
                transfer_id,
                sent_chunks: recv,
                total_chunks: total,
                filename: fname.clone(),
                total_size: sz,
                is_outgoing: false,
                peer,
                kind: fkind,
            })
            .await;

        if done {
            let sha_expected = inc.sha256;
            let maybe_data = inc.assemble();
            if let Some(data) = maybe_data {
                let sha_actual = file_transfer::hash_file(&data);
                if sha_actual != sha_expected {
                    debug!(
                        "[{}] ❌ FILE: хэш не совпадает для «{}»!",
                        now, fname
                    );
                    if file_transfer::is_voice_filename(&fname) {
                        crate::voice::voice_log(&format!(
                            "hash mismatch {} — voice_ack(false)",
                            transfer_id_to_hex(&transfer_id)
                        ));
                        voice_outcome = Some((transfer_id, false));
                    }
                    let _ = event_tx
                        .send(NetworkEvent::FileError {
                            transfer_id,
                            reason: format!("Ошибка целостности файла «{}»", fname),
                        })
                        .await;
                } else {
                    let data = match crate::wire_compress::unpack(&data) {
                        Ok(plain) => plain,
                        Err(e) => {
                            debug!("[{}] ❌ FILE: распаковка «{}»: {e}", now, fname);
                            if file_transfer::is_voice_filename(&fname) {
                                voice_outcome = Some((transfer_id, false));
                            }
                            let _ = event_tx
                                .send(NetworkEvent::FileError {
                                    transfer_id,
                                    reason: format!("Не удалось распаковать «{}»", fname),
                                })
                                .await;
                            incoming_transfers.remove(&transfer_id);
                            return voice_outcome;
                        }
                    };
                    let save_path = if file_transfer::is_voice_filename(&fname) {
                        if let Some(ref dir) = incoming_transfers
                            .get(&transfer_id)
                            .and_then(|t| t.save_dir.clone())
                        {
                            file_transfer::unique_download_path_in(dir, &fname)
                        } else {
                            file_transfer::unique_download_path_in_path(
                                &file_transfer::voice_dir_absolute(),
                                &fname,
                            )
                        }
                    } else {
                        file_transfer::cache_path_for(&transfer_id_to_hex(&transfer_id), &fname)
                    };
                    let saved_to = save_path.display().to_string();
                    let public_name = if file_transfer::is_voice_filename(&fname) {
                        fname.clone()
                    } else {
                        file_transfer::filename_from_bytes(&fname, &data)
                    };
                    let write_res = if file_transfer::is_voice_filename(&fname) {
                        std::fs::write(&save_path, &data).map_err(|e| e.to_string())
                    } else {
                        file_transfer::write_encrypted_cache(
                            &save_path,
                            &data,
                            file_cache_key,
                            &public_name,
                        )
                    };
                    match write_res {
                        Ok(_) => {
                            debug!(
                                "[{}] ✅ FILE: «{}» сохранён → {}",
                                now, public_name, saved_to
                            );
                            if file_transfer::is_voice_filename(&fname) {
                                crate::voice::voice_log(&format!(
                                    "received {} -> {}",
                                    fname, saved_to
                                ));
                                voice_outcome = Some((transfer_id, true));
                            }
                            let _ = event_tx
                                .send(NetworkEvent::FileComplete {
                                    transfer_id,
                                    filename: public_name,
                                    saved_to,
                                    is_outgoing: false,
                                    peer,
                                })
                                .await;
                        }
                        Err(e) => {
                            if file_transfer::is_voice_filename(&fname) {
                                crate::voice::voice_log(&format!(
                                    "receive save fail {fname}: {e}"
                                ));
                                voice_outcome = Some((transfer_id, false));
                            }
                            let _ = event_tx
                                .send(NetworkEvent::FileError {
                                    transfer_id,
                                    reason: format!("Не удалось сохранить «{}»: {}", fname, e),
                                })
                                .await;
                        }
                    }
                }
            }
            incoming_transfers.remove(&transfer_id);
        }
    }
    voice_outcome
}

async fn complete_empty_outgoing_file(
    transfer_id: [u8; 16],
    outgoing_transfers: &mut HashMap<[u8; 16], file_transfer::OutgoingTransfer>,
    event_tx: &mpsc::Sender<NetworkEvent>,
) {
    let ready = outgoing_transfers.get(&transfer_id).is_some_and(|t| {
        t.accepted && t.chunks.is_empty()
    });
    if !ready {
        return;
    }
    if let Some(t) = outgoing_transfers.remove(&transfer_id) {
        let _ = event_tx
            .send(NetworkEvent::FileComplete {
                transfer_id,
                filename: t.filename,
                saved_to: String::new(),
                is_outgoing: true,
                peer: t.peer,
            })
            .await;
    }
}

#[cfg_attr(not(feature = "egui-ui"), allow(dead_code))]
pub(crate) enum UICommand {
    Dial(String),
    DialPeer(PeerId, Vec<Multiaddr>),
    SearchPeer(PeerId),
    /// Force (re)start E2EE Hello with a connected chat peer.
    EnsureChatSession(PeerId),
    /// Зарегистрировать контакты для авто-дозвона (в т.ч. без multiaddr → relay).
    WatchContacts(Vec<PeerId>),
    /// Убрать контакт из авто-дозвона и разорвать соединение.
    ForgetContact(PeerId),
    /// Перечитать bootstrap из vault + глобальные источники и переподключиться.
    ReloadBootstraps(Vec<String>),
    /// Войти в сеть через один узел: IP, IP:PORT или полный multiaddr; после коннекта — kad.bootstrap.
    JoinViaNode(String),
    /// Собрать PeerId из kbuckets и отправить в UI.
    SnapshotDhtRoutingPeers,
    /// Н-2: писать последние onion-маршруты в память/UI (по умолчанию выкл.).
    SetOnionTrace(bool),
    SendMessage {
        sender_name: String,
        text: String,
        recipient: Option<PeerId>,
        message_id: Option<String>,
        is_retry: bool,
    },
    /// Сообщение в групповой чат: fan-out каждому участнику (кроме себя).
    SendGroupMessage {
        sender_name: String,
        text: String,
        group_id: String,
        members: Vec<PeerId>,
        message_id: Option<String>,
        is_retry: bool,
        voice_path: Option<String>,
        voice_duration_secs: f32,
        voice_transfer_id: Option<[u8; 16]>,
        /// Участники, которым нужен только file-transfer (чат уже доставлен).
        voice_only_members: Vec<PeerId>,
    },
    /// Синхронизация состава группы (pairwise E2EE).
    SendGroupSync {
        group_id: String,
        group_name: String,
        creator_id: String,
        members: Vec<crate::group::GroupMember>,
        recipients: Vec<PeerId>,
        version: u64,
        mls: bool,
    },
    SendGroupLeave {
        group_id: String,
        peer_id: String,
        recipients: Vec<PeerId>,
    },
    SendGroupDelete {
        group_id: String,
        recipients: Vec<PeerId>,
    },
    /// Один MLS-кадр всем перечисленным участникам.
    SendGroupMls {
        group_id: String,
        epoch: u64,
        body: Vec<u8>,
        recipients: Vec<PeerId>,
        message_id: String,
    },
    SendMlsKeyPackage {
        recipient: PeerId,
        group_id: String,
        body: Vec<u8>,
    },
    /// Уведомить собеседника, что мы прочитали его сообщения.
    SendReadReceipt {
        peer: PeerId,
        message_ids: Vec<String>,
    },
    // ─── Файловый sub-протокол ──────────────────────────────────────────────
    /// Отправить файл пиру. Сетевой таск читает файл и инициирует Offer.
    SendFile {
        recipient: PeerId,
        path: String,
        kind: file_transfer::FileKind,
        message_id: Option<String>,
        transfer_id: Option<[u8; 16]>,
        sender_name: String,
        /// Исходное имя (не путь кэша `*.vfc`).
        filename: String,
    },
    /// Голосовое сообщение: ChatMessage + file-transfer с фиксированным transfer_id.
    SendVoiceMessage {
        sender_name: String,
        recipient: PeerId,
        path: String,
        duration_secs: f32,
        message_id: String,
        transfer_id: [u8; 16],
        is_retry: bool,
    },
    /// Файл в группу: ChatMessage + file-transfer каждому участнику.
    SendGroupFile {
        sender_name: String,
        group_id: String,
        members: Vec<PeerId>,
        path: String,
        message_id: String,
        transfer_id: [u8; 16],
        is_retry: bool,
        filename: String,
    },
    /// Пользователь принял входящее предложение файла.
    AcceptFile {
        transfer_id: [u8; 16],
        from: PeerId,
        /// Директория сохранения, выбранная пользователем. `None` → `Загрузки/VOID Messenger`.
        save_dir: Option<String>,
    },
    /// Пользователь отклонил входящее предложение файла.
    RejectFile {
        transfer_id: [u8; 16],
        from: PeerId,
        reason: String,
    },
    /// Кэш X25519 prekey контактов (из vault).
    CachePeerPrekeys(Vec<(PeerId, [u8; 32])>),
    /// Опубликовать недоставленное в DHT/relay почтовые ящики получателей.
    /// `ack` = true только при durable handoff: Store Ack от bootstrap
    /// (или, без bootstrap — Ack любого пира / DHT Put Ok для текста).
    PublishOfflineOutbox {
        items: Vec<OfflineOutboxItem>,
        ack: Option<std_mpsc::Sender<bool>>,
    },
    /// Забрать свой почтовый ящик из DHT.
    FetchOfflineMailbox,
    /// Очереди контактов из vault: наша очередь и грант собеседника.
    CacheContactQueues(Vec<(PeerId, crate::queue_mail::ContactQueueRecord)>),
}

/// Элемент очереди для публикации в DHT-почту.
#[derive(Clone)]
pub(crate) struct OfflineOutboxItem {
    pub recipient: PeerId,
    pub message_id: String,
    pub kind: String,
    pub payload: Vec<u8>,
}

struct OpkFetch {
    recipient: PeerId,
    items: Vec<OfflineOutboxItem>,
    done: Option<PublishDone>,
    spk: Option<SignedPrekey>,
    opk: Option<OneTimePrekey>,
    spk_done: bool,
    opk_done: bool,
    taken: bool,
}

enum MailboxKadOp {
    MergePut {
        recipient: PeerId,
        new_envelopes: Vec<OfflineEnvelope>,
        done: Option<PublishDone>,
        record_bytes: Option<Vec<u8>>,
    },
    BundleHalf {
        shared: Arc<Mutex<OpkFetch>>,
        is_opk: bool,
    },
    /// Prefetch contact X25519 into peer_prekeys (for offline seal).
    CachePrekey {
        peer: PeerId,
        prekey_bytes: Option<Vec<u8>>,
    },
    AwaitPut {
        done: Option<PublishDone>,
    },
}

type PublishDone = Arc<dyn Fn(bool) + Send + Sync>;

/// Countdown gate: `true` only if every recipient unit reported ok.
fn publish_result_token(tx: std_mpsc::Sender<bool>, total: u32) -> PublishDone {
    let left = Arc::new(AtomicU32::new(total.max(1)));
    let fails = Arc::new(AtomicU32::new(0));
    Arc::new(move |ok: bool| {
        if !ok {
            fails.fetch_add(1, Ordering::SeqCst);
        }
        if left.fetch_sub(1, Ordering::SeqCst) == 1 {
            let all_ok = fails.load(Ordering::SeqCst) == 0;
            let _ = tx.send(all_ok);
        }
    })
}

/// Waits until every sealed envelope has a durable Store Ack, or (LAN-only)
/// DHT Ok for text-only batches when `allow_dht_fallback` is set.
struct ActiveHandoff {
    state: Mutex<EnvelopeHandoffState>,
    done: PublishDone,
    fired: AtomicBool,
}

impl ActiveHandoff {
    fn new(
        envelopes: &[OfflineEnvelope],
        done: PublishDone,
        allow_dht_fallback: bool,
    ) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(EnvelopeHandoffState::from_envelopes(
                envelopes,
                allow_dht_fallback,
            )),
            done,
            fired: AtomicBool::new(false),
        })
    }

    fn fire(&self, ok: bool) {
        if self.fired.swap(true, Ordering::SeqCst) {
            return;
        }
        (self.done)(ok);
    }

    fn note_store_ack(&self, message_id: &str) {
        let settle = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.on_store_ack(message_id)
        };
        if let Some(ok) = settle {
            self.fire(ok);
        }
    }

    fn note_dht_ok(&self) {
        let settle = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.on_dht_ok()
        };
        if let Some(ok) = settle {
            self.fire(ok);
        }
    }

    fn note_fail(&self) {
        let settle = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            st.on_fail()
        };
        if let Some(ok) = settle {
            self.fire(ok);
        }
    }
}

fn signal_publish_done(done: &Option<PublishDone>, ok: bool) {
    if let Some(d) = done {
        d(ok);
    }
}

/// Each recipient must call the shared gate at most once (legacy fail path).
fn once_publish_gate(inner: PublishDone) -> PublishDone {
    let fired = Arc::new(AtomicBool::new(false));
    Arc::new(move |ok: bool| {
        if fired.swap(true, Ordering::SeqCst) {
            return;
        }
        inner(ok);
    })
}

/// Голос и файлы не годятся для DHT-записи почтового ящика: та ограничена
/// ~64 КБ на весь ящик. Куски идут через relay/bootstrap (`publish_relay_mail`).
fn dht_eligible_envelopes(envelopes: &[OfflineEnvelope]) -> Vec<OfflineEnvelope> {
    envelopes
        .iter()
        .filter(|e| !e.is_offline_blob())
        .cloned()
        .collect()
}

fn publish_self_prekey(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_peer_id: PeerId,
    published: &crate::offline_mail::PublishedPrekey,
) {
    let ttl = published
        .not_after
        .saturating_sub(crate::offline_mail::prekey_unix_now())
        .max(60);
    let record = kad::Record {
        key: prekey_record_key(local_peer_id),
        value: published.dht_value.clone(),
        publisher: Some(local_peer_id),
        expires: Some(Instant::now() + Duration::from_secs(ttl)),
    };
    let _ = swarm
        .behaviour_mut()
        .kad
        .put_record(record, kad::Quorum::One);
}

/// RequestId → (bootstrap PeerId, published SPK pubkey) для нашего `PrekeyPut`.
type OutboundPrekeyPuts = HashMap<libp2p::request_response::OutboundRequestId, (PeerId, [u8; 32])>;
/// RequestId → (bootstrap PeerId, expected SPK pubkey) для `PrekeyGet` на свой же PeerId:
/// подтверждаем, что нода реально сохранила ключ и отдаёт его.
type OutboundPrekeySelfChecks =
    HashMap<libp2p::request_response::OutboundRequestId, (PeerId, [u8; 32])>;

/// Put X25519 prekey on connected bootstrap nodes (offline seal without DHT/Hello).
fn publish_self_prekey_to_bootstraps(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_peer_id: PeerId,
    published: &crate::offline_mail::PublishedPrekey,
    opks: &[OneTimePrekey],
    bootstrap_peer_ids: &HashSet<PeerId>,
    track: &mut OutboundPrekeyPuts,
) {
    if bootstrap_peer_ids.is_empty() {
        return;
    }
    let packet = V1Packet::PrekeyPut {
        peer_id: local_peer_id.to_string(),
        public_key: published.pk,
        not_after: published.not_after,
        sig: published.sig.clone(),
        opks: opks.to_vec(),
        kem_ek: published.kem_ek.clone(),
    };
    for peer in swarm.connected_peers().copied().collect::<Vec<_>>() {
        if !bootstrap_peer_ids.contains(&peer) {
            continue;
        }
        let rid = swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer, wire_out(&peer, packet.clone()));
        track.insert(rid, (peer, published.pk));
    }
}

type OutboundPrekeyGets = HashMap<
    libp2p::request_response::OutboundRequestId,
    (PeerId, Vec<OfflineOutboxItem>, Option<PublishDone>),
>;

fn request_prekey_from_bootstraps(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    recipient: PeerId,
    items: Vec<OfflineOutboxItem>,
    done: Option<PublishDone>,
    track: &mut OutboundPrekeyGets,
) -> bool {
    dial_missing_bootstraps(swarm, bootstrap_peer_ids, void_bootstraps);
    let packet = V1Packet::PrekeyGet {
        peer_id: recipient.to_string(),
    };
    let mut sent = false;
    for peer in swarm.connected_peers().copied().collect::<Vec<_>>() {
        if !bootstrap_peer_ids.contains(&peer) {
            continue;
        }
        let rid = swarm
            .behaviour_mut()
            .request_response
            .send_request(&peer, wire_out(&peer, packet.clone()));
        track.insert(rid, (recipient, items.clone(), done.clone()));
        sent = true;
    }
    sent
}

fn republish_local_prekeys(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_key: &libp2p::identity::Keypair,
    local_peer_id: PeerId,
    bootstrap_peer_ids: &HashSet<PeerId>,
    prekey_puts: &mut OutboundPrekeyPuts,
) {
    let Some(bundle) = crate::offline_mail::load_local_prekeys(
        local_key,
        &crate::paths::data_file(crate::offline_mail::PREKEY_FILE),
    ) else {
        return;
    };
    publish_self_prekey(swarm, local_peer_id, &bundle.published);
    publish_self_prekey_to_bootstraps(
        swarm,
        local_peer_id,
        &bundle.published,
        &bundle.opks,
        bootstrap_peer_ids,
        prekey_puts,
    );
}

#[allow(clippy::too_many_arguments)]
async fn finish_opk_half(
    shared: Arc<Mutex<OpkFetch>>,
    is_opk: bool,
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_key: &libp2p::identity::Keypair,
    peer_prekeys: &mut HashMap<PeerId, [u8; 32]>,
    seal_prekeys: &mut HashMap<PeerId, [u8; 32]>,
    opk_sealed: &mut HashSet<PeerId>,
    relay_mail_store: &mut HashMap<String, Vec<OfflineEnvelope>>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    local_peer_id: PeerId,
    my_public_key_bytes: &[u8; 32],
    pending_relay: &mut PendingRelayQueue,
    pending_relay_gates: &mut HashMap<(PeerId, PeerId), Arc<ActiveHandoff>>,
    outbound_mailbox_stores: &mut MailboxStoreTrack,
    pending_kad_mail: &mut HashMap<kad::QueryId, MailboxKadOp>,
    write_grants: &HashMap<PeerId, crate::queue_mail::QueueGrant>,
    stored_mail_ids: &HashMap<(PeerId, String), HashSet<PeerId>>,
    outbound_prekey_gets: &OutboundPrekeyGets,
    event_tx: &mpsc::Sender<NetworkEvent>,
) {
    let ready = {
        let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
        if is_opk {
            g.opk_done = true;
        } else {
            g.spk_done = true;
        }
        if g.taken || !g.spk_done || !g.opk_done {
            None
        } else {
            g.taken = true;
            Some((
                g.recipient,
                g.spk,
                g.opk.clone(),
                std::mem::take(&mut g.items),
                g.done.clone(),
            ))
        }
    };
    let Some((recipient, spk, opk, items, done)) = ready else {
        return;
    };
    let material = seal_material(spk, opk.as_ref(), crate::offline_mail::prekey_unix_now());
    if let Some(material) = material {
        if opk_sealed.contains(&recipient) {
            return;
        }
        seal_prekeys.insert(recipient, material.spk);
        let _ = event_tx
            .send(NetworkEvent::PeerPrekey {
                peer: recipient,
                public_key: material.spk,
            })
            .await;
        opk_sealed.insert(recipient);
        seal_and_publish_offline_batch(
            swarm,
            local_key,
            peer_prekeys,
            relay_mail_store,
            bootstrap_peer_ids,
            void_bootstraps,
            local_peer_id,
            my_public_key_bytes,
            pending_relay,
            pending_relay_gates,
            outbound_mailbox_stores,
            pending_kad_mail,
            write_grants,
            stored_mail_ids,
            recipient,
            material.spk,
            material.opk_id,
            material.opk_pk,
            &material.kem_ek,
            items,
            done,
        );
    } else if let Some(spk) = spk.filter(|s| {
        crate::offline_mail::prekey_is_sealable(*s, crate::offline_mail::prekey_unix_now())
    }) {
        if !opk_sealed.contains(&recipient) {
            opk_sealed.insert(recipient);
            let _ = seal_and_publish_offline_batch(
                swarm,
                local_key,
                peer_prekeys,
                relay_mail_store,
                bootstrap_peer_ids,
                void_bootstraps,
                local_peer_id,
                my_public_key_bytes,
                pending_relay,
                pending_relay_gates,
                outbound_mailbox_stores,
                pending_kad_mail,
                write_grants,
                stored_mail_ids,
                recipient,
                spk.pk,
                [0u8; 16],
                [0u8; 32],
                if spk.kem_ek.iter().any(|b| *b != 0) {
                    &spk.kem_ek
                } else {
                    &[]
                },
                items,
                done,
            );
        }
    } else if !opk_sealed.contains(&recipient)
        && !outbound_prekey_gets.values().any(|(r, _, _)| *r == recipient)
    {
        signal_publish_done(&done, false);
        let _ = event_tx
            .send(NetworkEvent::Status(format!(
                "⚠ Нет prekey {} — письмо ждёт в исходящих",
                &recipient.to_string()[..8.min(recipient.to_string().len())]
            )))
            .await;
    }
}

fn note_bundle_record(shared: &Mutex<OpkFetch>, is_opk: bool, value: &[u8]) {
    let mut g = shared.lock().unwrap_or_else(|e| e.into_inner());
    let owner = g.recipient;
    if is_opk {
        if let Some(list) = decode_opk_bundle(&owner, value) {
            g.opk = list.into_iter().next();
        }
    } else if let Some(sp) = verify_signed_prekey(&owner, value) {
        if crate::offline_mail::prekey_is_sealable(sp, crate::offline_mail::prekey_unix_now()) {
            g.spk = Some(sp);
        }
    }
}

fn seal_and_publish_offline_batch(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_key: &libp2p::identity::Keypair,
    peer_prekeys: &mut HashMap<PeerId, [u8; 32]>,
    relay_mail_store: &mut HashMap<String, Vec<OfflineEnvelope>>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    local_peer_id: PeerId,
    my_public_key_bytes: &[u8; 32],
    pending_relay: &mut PendingRelayQueue,
    pending_relay_gates: &mut HashMap<(PeerId, PeerId), Arc<ActiveHandoff>>,
    outbound_mailbox_stores: &mut MailboxStoreTrack,
    pending_kad_mail: &mut HashMap<kad::QueryId, MailboxKadOp>,
    write_grants: &HashMap<PeerId, crate::queue_mail::QueueGrant>,
    stored_mail_ids: &HashMap<(PeerId, String), HashSet<PeerId>>,
    recipient: PeerId,
    pk_bytes: [u8; 32],
    opk_id: [u8; 16],
    opk_pk: [u8; 32],
    kem_ek: &[u8],
    items: Vec<OfflineOutboxItem>,
    done: Option<PublishDone>,
) -> bool {
    peer_prekeys.insert(recipient, pk_bytes);
    let mut sealed = Vec::new();
    // Один одноразовый ключ открывает один конверт: получатель стирает его.
    // Пачка кусков печатается на signed-prekey, иначе второй кусок уже не открывается.
    let spk_only = items.len() != 1 || opk_id == [0u8; 16];
    for item in items {
        let sealed_one = if spk_only {
            if kem_ek.is_empty() {
                seal_for_recipient(
                    local_key,
                    &recipient,
                    &crypto::PublicKey::from(pk_bytes),
                    &local_peer_id,
                    my_public_key_bytes,
                    &item.message_id,
                    &item.kind,
                    &item.payload,
                )
            } else {
                crate::offline_mail::seal_for_recipient_kem(
                    local_key,
                    &recipient,
                    &crypto::PublicKey::from(pk_bytes),
                    &local_peer_id,
                    my_public_key_bytes,
                    &item.message_id,
                    &item.kind,
                    &item.payload,
                    kem_ek,
                )
            }
        } else {
            seal_with_opk(
                local_key,
                &recipient,
                &crypto::PublicKey::from(pk_bytes),
                opk_id,
                &crypto::PublicKey::from(opk_pk),
                &local_peer_id,
                my_public_key_bytes,
                &item.message_id,
                &item.kind,
                &item.payload,
            )
        };
        if let Ok(env) = sealed_one {
            note_outer_item_id(&env.message_id, &item.message_id);
            sealed.push(env);
        }
    }
    if sealed.is_empty() {
        signal_publish_done(&done, false);
        return false;
    }
    if RelayMailbox::merge(
        relay_mail_store,
        &recipient.to_string(),
        sealed.clone(),
    ) {
        let _ = RelayMailbox::save(relay_mail_store);
    }
    // Очередь включена: DHT не второй ящик по PeerId.
    let allow_dht = false;
    let done_cb: PublishDone = done.unwrap_or_else(|| Arc::new(|_| {}) as PublishDone);
    let handoff = Some(ActiveHandoff::new(&sealed, done_cb, allow_dht));
    publish_relay_mail(
        swarm,
        bootstrap_peer_ids,
        void_bootstraps,
        local_peer_id,
        recipient,
        &sealed,
        pending_relay,
        pending_relay_gates,
        outbound_mailbox_stores,
        &handoff,
        write_grants.get(&recipient),
        stored_mail_ids,
    );
    if let Some(h) = &handoff {
        let tracked = outbound_mailbox_stores
            .values()
            .any(|e| Arc::ptr_eq(&e.handoff, h))
<<<<<<< HEAD
            || pending_store_has_handoff(h);
=======
<<<<<<< HEAD
            || mailbox_onion_has_handoff(h);
=======
            || pending_store_has_handoff(h);
>>>>>>> master
>>>>>>> onion_fix
        let queued = pending_relay_gates.values().any(|g| Arc::ptr_eq(g, h));
        if !tracked && !queued && !accept_dht_as_full_handoff(&sealed, allow_dht) {
            warn!("VOID: нет bootstrap-ноды для offline (после prekey)");
            h.note_fail();
            return false;
        }
    }
    if allow_dht {
        let for_dht = dht_eligible_envelopes(&sealed);
        let dht_done: Option<PublishDone> = handoff.as_ref().map(|h| {
            let h = h.clone();
            Arc::new(move |ok: bool| {
                if ok {
                    h.note_dht_ok();
                }
            }) as PublishDone
        });
        start_mailbox_merge_put(swarm, pending_kad_mail, recipient, for_dht, dht_done);
    }
    true
}

fn start_mailbox_merge_put(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    pending_kad_mail: &mut HashMap<kad::QueryId, MailboxKadOp>,
    recipient: PeerId,
    new_envelopes: Vec<OfflineEnvelope>,
    done: Option<PublishDone>,
) {
    let qid = swarm
        .behaviour_mut()
        .kad
        .get_record(mailbox_record_key(recipient));
    pending_kad_mail.insert(
        qid,
        MailboxKadOp::MergePut {
            recipient,
            new_envelopes,
            done,
            record_bytes: None,
        },
    );
}

fn merge_envelopes(
    existing: &[OfflineEnvelope],
    new_envelopes: &[OfflineEnvelope],
) -> Vec<OfflineEnvelope> {
    let mut out: Vec<OfflineEnvelope> = existing.to_vec();
    for env in new_envelopes {
        if out.iter().any(|e| e.message_id == env.message_id) {
            continue;
        }
        out.push(env.clone());
    }
    out
}

fn put_mailbox_envelopes(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    pending_kad_mail: &mut HashMap<kad::QueryId, MailboxKadOp>,
    local_peer_id: PeerId,
    recipient: PeerId,
    envelopes: &[OfflineEnvelope],
    done: Option<PublishDone>,
) {
    let Ok(value) = encode_mailbox(envelopes) else {
        // DHT encode fail: do not settle false here — relay Store Ack may still
        // confirm handoff. Exit timeout covers total failure.
        return;
    };
    let record = kad::Record {
        key: mailbox_record_key(recipient),
        value,
        publisher: Some(local_peer_id),
        expires: Some(Instant::now() + Duration::from_secs(MAILBOX_TTL_SECS)),
    };
    match swarm
        .behaviour_mut()
        .kad
        .put_record(record, kad::Quorum::One)
    {
        Ok(qid) => {
            if done.is_some() {
                pending_kad_mail.insert(qid, MailboxKadOp::AwaitPut { done });
            }
        }
        // Put setup failed — leave gate open for relay Ack / exit timeout.
        Err(_) => {}
    }
}

/// Пачки прямого OfflineMailboxStore: не больше 16 конвертов и 384 КиБ `ct`
/// на один RR-запрос (даже в JSON с ~3.5x расширением укладывается в 4 МиБ
/// REQUEST_MAX_BYTES и сильно ниже MAX_STORE_ENVELOPES = 64, вместо 50–300
/// отдельных потоков на одно голосовое/файл).
const MAILBOX_STORE_BATCH_MAX: usize = 16;
const MAILBOX_STORE_BATCH_MAX_CT_BYTES: usize = 384 * 1024;

fn batch_peer_mailbox_envelopes(envelopes: &[OfflineEnvelope]) -> Vec<Vec<OfflineEnvelope>> {
    let mut batches: Vec<Vec<OfflineEnvelope>> = Vec::new();
    let mut cur: Vec<OfflineEnvelope> = Vec::new();
    let mut cur_ct = 0usize;
    for env in envelopes {
        let len = env.ct.len();
        if !cur.is_empty()
            && (cur.len() >= MAILBOX_STORE_BATCH_MAX
                || cur_ct.saturating_add(len) > MAILBOX_STORE_BATCH_MAX_CT_BYTES)
        {
            batches.push(std::mem::take(&mut cur));
            cur_ct = 0;
        }
        cur.push(env.clone());
        cur_ct = cur_ct.saturating_add(len);
    }
    if !cur.is_empty() {
        batches.push(cur);
    }
    batches
}

struct MailboxStoreEntry {
    handoff: Arc<ActiveHandoff>,
    recipient: PeerId,
    outer_ids: Vec<String>,
    dest: PeerId,
    /// Present when sent as `QueueStore`: if the node rejects (e.g. queue missing after
    /// node restart/change), immediately fall back to `OfflineMailboxStore` for this envelope.
    queue_fallback: Option<([u8; 32], OfflineEnvelope)>,
}

type MailboxStoreTrack = HashMap<libp2p::request_response::OutboundRequestId, MailboxStoreEntry>;

/// Maximum concurrent `QueueStore` / `OfflineMailboxStore` RR streams in flight per bootstrap
/// destination. Without this cap, uploading a multi-megabyte offline file (200–350 chunks) fires
/// 300+ simultaneous `QueueStore` streams, saturates `max_concurrent_streams(256)` / yamux, and
/// causes `libp2p_request_response` to drop inbound `OnionDeliver` / `Hello` / `Delivered` streams.
const MAX_INFLIGHT_MAILBOX_STORES_PER_DEST: usize = 12;

struct QueuedMailboxStore {
    dest: PeerId,
    recipient: PeerId,
    packet: V1Packet,
    outer_ids: Vec<String>,
    handoff: Option<Arc<ActiveHandoff>>,
    queue_fallback: Option<([u8; 32], OfflineEnvelope)>,
    log_direct_batch: bool,
}

fn pending_store_queue() -> std::sync::MutexGuard<'static, VecDeque<QueuedMailboxStore>> {
    static Q: OnceLock<Mutex<VecDeque<QueuedMailboxStore>>> = OnceLock::new();
    Q.get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn pending_store_has_handoff(handoff: &Arc<ActiveHandoff>) -> bool {
    pending_store_queue().iter().any(|q| {
        q.handoff
            .as_ref()
            .is_some_and(|h| Arc::ptr_eq(h, handoff))
    })
}

fn pending_store_has_recipient(recipient: PeerId) -> bool {
    pending_store_queue()
        .iter()
        .any(|q| q.recipient == recipient)
}

fn pending_store_fail_for_dest(dest: PeerId, store_track: &MailboxStoreTrack) {
    let mut dropped: Vec<Arc<ActiveHandoff>> = Vec::new();
    {
        let mut q = pending_store_queue();
        let mut kept = VecDeque::with_capacity(q.len());
        while let Some(item) = q.pop_front() {
            if item.dest == dest {
                if let Some(h) = item.handoff {
                    dropped.push(h);
                }
            } else {
                kept.push_back(item);
            }
        }
        *q = kept;
    }
    for h in dropped {
        let still = store_track.values().any(|e| Arc::ptr_eq(&e.handoff, &h))
            || pending_store_has_handoff(&h);
        if !still {
            h.note_fail();
        }
    }
}

fn pump_mailbox_stores(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    store_track: &mut MailboxStoreTrack,
) {
    let mut to_send: Vec<QueuedMailboxStore> = Vec::new();
    let mut inflight_by_dest: HashMap<PeerId, usize> = HashMap::new();
    for entry in store_track.values() {
        *inflight_by_dest.entry(entry.dest).or_insert(0) += 1;
    }
    {
        let mut q = pending_store_queue();
        let mut deferred = VecDeque::new();
        while let Some(item) = q.pop_front() {
            if !swarm.is_connected(&item.dest) {
                deferred.push_back(item);
                continue;
            }
            let count = inflight_by_dest.entry(item.dest).or_insert(0);
            if *count < MAX_INFLIGHT_MAILBOX_STORES_PER_DEST {
                *count += 1;
                to_send.push(item);
            } else {
                deferred.push_back(item);
            }
        }
        *q = deferred;
    }
    for item in to_send {
        if item.log_direct_batch {
            let ds = item.dest.to_string();
            let recip = item.recipient.to_string();
            let first = item
                .outer_ids
                .first()
                .map(|s| &s[..8.min(s.len())])
                .unwrap_or("?");
            debug!(
                "[mailbox] 📦 OfflineMailboxStore → {} (получатель {}, {} шт., first {})",
                &ds[..16.min(ds.len())],
                &recip[..16.min(recip.len())],
                item.outer_ids.len(),
                first
            );
        }
        let rid = rr_send(swarm, &item.dest, item.packet);
        track_mailbox_rr(
            rid,
            store_track,
            &item.handoff,
            item.recipient,
            item.outer_ids,
            item.dest,
            item.queue_fallback,
        );
    }
}

/// Prioritize text/control offline items ahead of file/voice chunks so a short message is
/// never head-of-line blocked behind hundreds of chunks of an older large attachment.
fn prioritize_offline_outbox_items(items: &mut [OfflineOutboxItem]) {
    items.sort_by_key(|item| {
        if item.kind == crate::offline_mail::OFFLINE_FILE_CHUNK_KIND
            || item.kind == crate::offline_mail::OFFLINE_VOICE_CHUNK_KIND
        {
            1u8
        } else {
            0u8
        }
    });
}

/// A `Hello` carrying a non-empty ML-KEM ciphertext (`kem_ct`) is strictly a Responder reply,
/// never an Initiator request. If we no longer have a matching `pending_handshakes` entry
/// (e.g., an earlier queued duplicate reply arrived out of order after our session is already
/// established), we must ignore it instead of tearing down the live session.
fn should_ignore_incoming_hello_as_stale_reply(
    has_pending_handshake: bool,
    kem_ct_non_empty: bool,
) -> bool {
    !has_pending_handshake && kem_ct_non_empty
}

/// Reject out-of-order older `Hello` frames (e.g. a stale `Hello` flushed from a node's
/// `pending_onion` buffer after a newer `Hello` already established a session).
fn incoming_hello_is_older_ts(last_ts: Option<u64>, ts: u64) -> bool {
    ts > 0 && last_ts.is_some_and(|prev| ts < prev)
}

/// Decide whether a peer's E2EE session appears silently desynced (common over onion where
/// `V2Mail::Encrypted` omits sender identity and trial-decrypt misses cannot directly signal
/// `Hello` back): session is not brand-new, no packet has decrypted from the peer recently,
/// and multiple send retries went unacknowledged outside the reset cooldown.
fn should_reset_stale_e2ee_session(
    session_age: Duration,
    last_decrypted_age: Option<Duration>,
    unacked_retries: u32,
    since_last_reset: Option<Duration>,
) -> bool {
    const MIN_SESSION_AGE: Duration = Duration::from_secs(4);
    const RECENT_DECRYPT_GRACE: Duration = Duration::from_secs(4);
    const RESET_COOLDOWN: Duration = Duration::from_secs(12);
    const MIN_UNACKED_RETRIES: u32 = 2;

    if session_age < MIN_SESSION_AGE || unacked_retries < MIN_UNACKED_RETRIES {
        return false;
    }
    if last_decrypted_age.is_some_and(|d| d < RECENT_DECRYPT_GRACE) {
        return false;
    }
    if since_last_reset.is_some_and(|d| d < RESET_COOLDOWN) {
        return false;
    }
    true
}

/// Maps v3 envelope `outer_id` → original `OfflineOutboxItem.message_id` so `stored_mail_ids`
/// deduplicates already-uploaded items instead of re-sealing/re-uploading them every retry.
fn outer_item_id_map() -> std::sync::MutexGuard<'static, HashMap<String, String>> {
    static MAP: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

fn note_outer_item_id(outer_id: &str, item_id: &str) {
    let mut g = outer_item_id_map();
    if g.len() >= 4096 {
        g.clear();
    }
    g.insert(outer_id.to_string(), item_id.to_string());
}

fn resolve_outer_item_id(outer_id: &str) -> String {
    outer_item_id_map()
        .get(outer_id)
        .cloned()
        .unwrap_or_else(|| outer_id.to_string())
}

/// Tracks `(bootstrap_peer, queue_id)` pairs where `QueueStore` was rejected by the node
/// (e.g. node restarted or changed PeerId before recipient re-registered its queue).
const QUEUE_REJECT_COOLDOWN: Duration = Duration::from_secs(60);

fn queue_store_rejected_map() -> std::sync::MutexGuard<'static, HashMap<(PeerId, [u8; 32]), Instant>> {
    static MAP: OnceLock<Mutex<HashMap<(PeerId, [u8; 32]), Instant>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Returns `true` if this is the first rejection in the current cooldown window.
fn queue_store_mark_rejected(dest: PeerId, queue_id: [u8; 32]) -> bool {
    let mut g = queue_store_rejected_map();
    let now = Instant::now();
    let was_active = g
        .get(&(dest, queue_id))
        .is_some_and(|t| now.duration_since(*t) < QUEUE_REJECT_COOLDOWN);
    g.insert((dest, queue_id), now);
    !was_active
}

fn queue_store_is_rejected(dest: PeerId, queue_id: [u8; 32]) -> bool {
    let g = queue_store_rejected_map();
    g.get(&(dest, queue_id))
        .is_some_and(|t| t.elapsed() < QUEUE_REJECT_COOLDOWN)
}

fn queue_store_clear_for_queue(queue_id: [u8; 32]) {
    queue_store_rejected_map().retain(|(_, q), _| *q != queue_id);
}

fn queue_store_clear_for_dest(dest: PeerId) {
    queue_store_rejected_map().retain(|(d, _), _| *d != dest);
}

fn peer_mailbox_packet(recipient: &str, env: &OfflineEnvelope) -> V1Packet {
    V1Packet::OfflineMailboxStore {
        recipient: recipient.to_string(),
        envelopes: vec![env.clone()],
    }
}

fn queue_grant_live(grant: Option<&crate::queue_mail::QueueGrant>, now: u64) -> bool {
    grant.is_some_and(|g| g.expiry > now)
}

fn queue_store_packet(
    env: &OfflineEnvelope,
    grant: Option<&crate::queue_mail::QueueGrant>,
) -> Option<V1Packet> {
    let grant = grant?;
    if grant.expiry <= crate::offline_mail::prekey_unix_now() {
        return None;
    }
    let blob = crate::queue_mail::pad_queue_blob(env).ok()?;
    let proof = crate::queue_mail::write_proof(&grant.write_token, &grant.queue_id, &blob);
    Some(V1Packet::QueueStore {
        queue_id: grant.queue_id,
        proof,
        blob,
    })
}

fn fanout_relay_mail(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_peer_id: PeerId,
    recipient: PeerId,
    envelopes: &[OfflineEnvelope],
    store_track: &mut MailboxStoreTrack,
    handoff: &Option<Arc<ActiveHandoff>>,
    // true только в LAN-режиме без bootstrap: тогда соседи — единственное хранилище
    // и их Ack закрывает handoff. С bootstrap копии обычным пирам не рассылаются.
    track_handoff: bool,
    grant: Option<&crate::queue_mail::QueueGrant>,
) {
    if envelopes.is_empty() || !track_handoff {
        return;
    }
    let peers: Vec<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| *p != local_peer_id && *p != recipient)
        .collect();
    if peers.is_empty() {
        return;
    }
    let recip = recipient.to_string();
    for env in envelopes {
        if let Some(extra) = queue_store_packet(env, grant) {
            for peer in &peers {
                let _ = rr_send(swarm, peer, extra.clone());
            }
        }
        let packet = peer_mailbox_packet(&recip, env);
        for peer in &peers {
            let rid = swarm
                .behaviour_mut()
                .request_response
                .send_request(peer, wire_out(peer, packet.clone()));
            if track_handoff {
                if let Some(h) = handoff {
                    store_track.insert(
                        rid,
                        MailboxStoreEntry {
                            handoff: h.clone(),
                            recipient,
                            outer_ids: vec![env.message_id.clone()],
                            dest: *peer,
                            queue_fallback: None,
                        },
                    );
                }
            }
        }
    }
}

/// Разослать офлайн-почту bootstrap-нодам. Если нода ещё не connected —
/// dial + очередь (раньше был dial-and-forget → mail терялся при выходе).
const MAX_INFLIGHT_MAILBOX_STORES_PER_DEST: usize = 8;
const ONION_MAILBOX_MAX_JSON_BYTES: usize = 58 * 1024;

fn track_mailbox_rr(
    rid: libp2p::request_response::OutboundRequestId,
    store_track: &mut MailboxStoreTrack,
    handoff: &Option<Arc<ActiveHandoff>>,
    recipient: PeerId,
<<<<<<< HEAD
    message_ids: Vec<String>,
=======
<<<<<<< HEAD
    env: OfflineEnvelope,
=======
    message_ids: Vec<String>,
>>>>>>> master
>>>>>>> onion_fix
    dest: PeerId,
    queue_fallback: Option<([u8; 32], OfflineEnvelope)>,
) {
    let message_id = env.message_id.clone();
    if let Some(token) = mailbox_onion_rr_token(&rid) {
<<<<<<< HEAD
        mailbox_onion_insert(
            token,
            MailboxOnionWait::Store {
                handoff: handoff.clone(),
                message_id,
                dest,
                recipient,
                env,
            },
        );
=======
        if let Some(h) = handoff {
            if let Some(message_id) = message_ids.into_iter().next() {
                mailbox_onion_insert(
                    token,
                    MailboxOnionWait::Store {
                        handoff: h.clone(),
                        message_id,
                    },
                );
            }
        }
>>>>>>> master
        return;
    }
    if let Some(h) = handoff {
        store_track.insert(
            rid,
            MailboxStoreEntry {
                handoff: h.clone(),
                recipient,
                outer_ids: message_ids,
                dest,
                queue_fallback,
            },
        );
    }
}

<<<<<<< HEAD
/// Прямой `OfflineMailboxStore` шлём пачками (до 16 конвертов / 384 КиБ `ct`);
/// `QueueStore` (64 КиБ бакет) и onion v2 — по одному конверту на запрос.
=======
<<<<<<< HEAD
fn envelope_fits_mailbox_onion_for(dest: PeerId, packet: &V1Packet) -> bool {
    if peer_supports_mbox_cbor(dest) {
        crate::protocol::encode_v1_packet(packet, crate::protocol::WireEncoding::Cbor)
            .map(|v| v.len() <= ONION_MAILBOX_MAX_JSON_BYTES)
            .unwrap_or(false)
    } else {
        envelope_fits_mailbox_onion(packet)
    }
}

fn envelope_fits_mailbox_onion(packet: &V1Packet) -> bool {
    serde_json::to_vec(packet)
        .map(|v| v.len() <= ONION_MAILBOX_MAX_JSON_BYTES)
        .unwrap_or(false)
}

/// Один конверт — один RR. Если до ящика есть onion entry, кадр уходит туда, не на сам ящик.
/// Ограничиваем число одновременных отправок на одну ноду (`MAX_INFLIGHT_MAILBOX_STORES_PER_DEST`),
/// чтобы большой outbox не забивал yamux (`TooManyStreams`).
=======
/// Прямой `OfflineMailboxStore` шлём пачками (до 16 конвертов / 384 КиБ `ct`);
/// `QueueStore` (64 КиБ бакет) и onion v2 — по одному конверту на запрос.
>>>>>>> master
>>>>>>> onion_fix
fn dispatch_mailbox_stores(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    dest: PeerId,
    recipient: PeerId,
    envelopes: &[OfflineEnvelope],
    pending_relay: &mut PendingRelayQueue,
    pending_relay_gates: &mut HashMap<(PeerId, PeerId), Arc<ActiveHandoff>>,
    store_track: &mut MailboxStoreTrack,
    handoff: &Option<Arc<ActiveHandoff>>,
    grant: Option<&crate::queue_mail::QueueGrant>,
) -> bool {
    if envelopes.is_empty() {
        return false;
    }
    let recip = recipient.to_string();
    let ready = onion_rt_mailbox_hops(dest, swarm.connected_peers().copied()).is_some();
    // Circuit-соединение от exit-ноды предназначено для доставки OnionDeliver,
    // а не для заливки тяжёлого OfflineMailboxStore — при наличии прямого entry
    // отправляем почту через 2-хопный mailbox onion.
    let connected = swarm.is_connected(&dest) && !onion_rt_is_relay_peer(dest);
    let now = crate::offline_mail::prekey_unix_now();
    let mut in_flight = store_track.values().filter(|e| e.dest == dest).count()
        + mailbox_onion_inflight_stores(dest);
    // Бит очереди уже обменян грантом. Если нода знает очередь — пишем в очередь;
    // если нода недавно отвергла QueueStore (например после рестарта/смены ноды, пока
    // получатель офлайн) — идём сразу в OfflineMailboxStore.
    let active_grant = grant.filter(|g| g.expiry > now && !queue_store_is_rejected(dest, g.queue_id));
    let queue_only = queue_grant_live(active_grant, now);
    let mut queued = Vec::new();
    let mut direct_legacy: Vec<OfflineEnvelope> = Vec::new();
    for env in envelopes {
<<<<<<< HEAD
=======
<<<<<<< HEAD
        if in_flight >= MAX_INFLIGHT_MAILBOX_STORES_PER_DEST {
            queued.push(env.clone());
            continue;
        }
        let packet = peer_mailbox_packet(&recip, env);
        // При наличии 2+ живых нод с v2-дескрипторами отправляем офлайн-почту
        // через 2+/3-хопный mailbox onion даже к напрямую подключённой ноде,
        // чтобы ящик не видел IP/PeerId отправителя.
        if ready && envelope_fits_mailbox_onion_for(dest, &packet) {
            if let Some(rid) = send_v1_to_peer(swarm, dest, packet.clone()) {
                track_mailbox_rr(
                    rid,
                    store_track,
                    handoff,
                    recipient,
                    env.clone(),
                    dest,
                    None,
                );
                in_flight += 1;
                continue;
            }
        }
=======
>>>>>>> master
>>>>>>> onion_fix
        if connected {
            if let Some(g) = active_grant {
                if let Some(extra) = queue_store_packet(env, Some(g)) {
                    if queue_only {
<<<<<<< HEAD
                        pending_store_queue().push_back(QueuedMailboxStore {
                            dest,
=======
<<<<<<< HEAD
                        track_mailbox_rr(
                            rid,
                            store_track,
                            handoff,
                            recipient,
                            env.clone(),
                            dest,
                            Some((g.queue_id, env.clone())),
                        );
                        in_flight += 1;
=======
                        pending_store_queue().push_back(QueuedMailboxStore {
                            dest,
>>>>>>> onion_fix
                            recipient,
                            packet: extra,
                            outer_ids: vec![env.message_id.clone()],
                            handoff: handoff.clone(),
                            queue_fallback: Some((g.queue_id, env.clone())),
                            log_direct_batch: false,
                        });
<<<<<<< HEAD
=======
>>>>>>> master
>>>>>>> onion_fix
                        continue;
                    }
                    pending_store_queue().push_back(QueuedMailboxStore {
                        dest,
                        recipient,
                        packet: extra,
                        outer_ids: vec![env.message_id.clone()],
                        handoff: None,
                        queue_fallback: None,
                        log_direct_batch: false,
                    });
                }
            }
<<<<<<< HEAD
            direct_legacy.push(env.clone());
            continue;
        }
=======
<<<<<<< HEAD
            let ds = dest.to_string();
            let mid = &env.message_id[..8.min(env.message_id.len())];
            debug!(
                "[mailbox] 📦 OfflineMailboxStore → {} (получатель {}, msg {})",
                &ds[..16.min(ds.len())],
                &recip[..16.min(recip.len())],
                mid
            );
            let rid = rr_send(swarm, &dest, packet);
            track_mailbox_rr(
                rid,
                store_track,
                handoff,
                recipient,
                env.clone(),
                dest,
                None,
            );
            in_flight += 1;
            continue;
        }
=======
            direct_legacy.push(env.clone());
            continue;
        }
>>>>>>> onion_fix
        let packet = peer_mailbox_packet(&recip, env);
        if ready {
            if let Some(rid) = send_v1_to_peer(swarm, dest, packet.clone()) {
                track_mailbox_rr(
                    rid,
                    store_track,
                    handoff,
                    recipient,
                    vec![env.message_id.clone()],
                    dest,
                    None,
                );
                continue;
            }
        }
>>>>>>> master
        queued.push(env.clone());
    }
    if !direct_legacy.is_empty() {
        for batch in batch_peer_mailbox_envelopes(&direct_legacy) {
            let ids: Vec<String> = batch.iter().map(|e| e.message_id.clone()).collect();
            let packet = V1Packet::OfflineMailboxStore {
                recipient: recip.clone(),
                envelopes: batch,
            };
            pending_store_queue().push_back(QueuedMailboxStore {
                dest,
                recipient,
                packet,
                outer_ids: ids,
                handoff: handoff.clone(),
                queue_fallback: None,
                log_direct_batch: true,
            });
        }
    }
    pump_mailbox_stores(swarm, store_track);
    if queued.is_empty() {
        return false;
    }
    pending_relay.enqueue(dest, recipient, queued);
    if let Some(h) = handoff {
        pending_relay_gates.insert((dest, recipient), h.clone());
    }
    true
}

fn fanout_relay_to_bootstraps(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    local_peer_id: PeerId,
    recipient: PeerId,
    envelopes: &[OfflineEnvelope],
    pending_relay: &mut PendingRelayQueue,
    pending_relay_gates: &mut HashMap<(PeerId, PeerId), Arc<ActiveHandoff>>,
    store_track: &mut MailboxStoreTrack,
    handoff: &Option<Arc<ActiveHandoff>>,
    grant: Option<&crate::queue_mail::QueueGrant>,
    stored_mail_ids: &HashMap<(PeerId, String), HashSet<PeerId>>,
) {
    if envelopes.is_empty() {
        return;
    }
    for pid in bootstrap_peer_ids {
        if *pid == local_peer_id || *pid == recipient {
            continue;
        }
        let need: Vec<OfflineEnvelope> = envelopes
            .iter()
            .filter(|env| {
                let item_id = resolve_outer_item_id(&env.message_id);
                let already_stored = stored_mail_ids
                    .get(&(recipient, item_id.clone()))
                    .is_some_and(|nodes| nodes.contains(pid));
                let already_inflight = store_track.values().any(|e| {
                    e.dest == *pid
                        && e.recipient == recipient
                        && resolve_outer_item_id(&e.outer_id) == item_id
                }) || mailbox_onion_has_item_for_dest(*pid, recipient, &item_id);
                !already_stored && !already_inflight
            })
            .cloned()
            .collect();
        if need.is_empty() {
            continue;
        }
        let queued = dispatch_mailbox_stores(
            swarm,
            *pid,
            recipient,
            &need,
            pending_relay,
            pending_relay_gates,
            store_track,
            handoff,
            grant,
        );
        if !queued {
            continue;
        }
        let addrs: Vec<Multiaddr> = void_bootstraps
            .iter()
            .filter(|ma| peer_id_from_multiaddr(ma) == Some(*pid))
            .cloned()
            .collect();
        if !addrs.is_empty() {
            dial_bootstrap_direct(swarm, *pid, addrs);
        }
    }
}

fn publish_relay_mail(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    local_peer_id: PeerId,
    recipient: PeerId,
    envelopes: &[OfflineEnvelope],
    pending_relay: &mut PendingRelayQueue,
    pending_relay_gates: &mut HashMap<(PeerId, PeerId), Arc<ActiveHandoff>>,
    store_track: &mut MailboxStoreTrack,
    handoff: &Option<Arc<ActiveHandoff>>,
    grant: Option<&crate::queue_mail::QueueGrant>,
    stored_mail_ids: &HashMap<(PeerId, String), HashSet<PeerId>>,
) {
    // With bootstraps: mail goes only to them. Without (LAN): connected peers
    // are the store, their Ack settles the gate.
    let track_ephemeral = bootstrap_peer_ids.is_empty();
    fanout_relay_mail(
        swarm,
        local_peer_id,
        recipient,
        envelopes,
        store_track,
        handoff,
        track_ephemeral,
        grant,
    );
    fanout_relay_to_bootstraps(
        swarm,
        bootstrap_peer_ids,
        void_bootstraps,
        local_peer_id,
        recipient,
        envelopes,
        pending_relay,
        pending_relay_gates,
        store_track,
        handoff,
        grant,
        stored_mail_ids,
    );
}

fn ordered_bootstrap_addrs(void_bootstraps: &[Multiaddr]) -> Vec<Multiaddr> {
    let mut addrs: Vec<Multiaddr> = void_bootstraps.to_vec();
    addrs.sort_by_key(|ma| {
        let s = ma.to_string();
        let rank = if s.contains("147.78.64.22") {
            0u8
        } else if is_likely_lan_addr(ma) {
            2
        } else {
            1
        };
        (rank, s)
    });
    addrs
}

/// Hop Ack: circuit уже в external_addresses (слушатель без Ack сюда не попадает).
fn hop_reservation_confirmed(swarm: &libp2p::Swarm<ChatBehaviour>) -> bool {
    swarm.external_addresses().any(is_circuit_addr)
}

/// Dial any configured bootstrap that is not yet connected (for store or fetch).
fn extra_bootstrap_dial_gate() -> std::sync::MutexGuard<'static, Option<Instant>> {
    static G: std::sync::OnceLock<std::sync::Mutex<Option<Instant>>> = std::sync::OnceLock::new();
    G.get_or_init(|| std::sync::Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

fn dial_missing_bootstraps(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
) {
    let up = swarm_has_bootstrap_tcp(swarm, bootstrap_peer_ids);
    if !up {
        {
            let mut g = bootstrap_ep_gate();
            g.live.clear();
        }
        ensure_void_node_dial(swarm, bootstrap_peer_ids);
    } else if !hop_reservation_confirmed(swarm) {
        // Живой TCP к ноде есть. Второй dial до Hop Ack рвёт HOP-стрим.
        return;
    } else {
        ensure_void_node_dial(swarm, bootstrap_peer_ids);
    }
    if up {
        let mut last = extra_bootstrap_dial_gate();
        if last.is_some_and(|t| t.elapsed() < Duration::from_secs(20)) {
            return;
        }
        *last = Some(Instant::now());
    }
    let mut seen_ep: HashSet<String> = HashSet::new();
    for ma in ordered_bootstrap_addrs(void_bootstraps) {
        if is_void_bootstrap_host(&ma) {
            continue;
        }
        let k = addr_endpoint_key(&ma);
        if !seen_ep.insert(k) {
            continue;
        }
        let pid = peer_id_from_multiaddr(&ma).unwrap_or(*swarm.local_peer_id());
        if pid == *swarm.local_peer_id() || swarm.is_connected(&pid) {
            continue;
        }
        dial_bootstrap_direct(swarm, pid, vec![ma]);
    }
}

fn flush_pending_relay_for_peer(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    pending_relay: &mut PendingRelayQueue,
    pending_relay_gates: &mut HashMap<(PeerId, PeerId), Arc<ActiveHandoff>>,
    store_track: &mut MailboxStoreTrack,
    peer: PeerId,
    write_grants: &HashMap<PeerId, crate::queue_mail::QueueGrant>,
) {
    for (recipient, envelopes) in pending_relay.take_for(&peer) {
        let handoff = pending_relay_gates.remove(&(peer, recipient));
        let _ = dispatch_mailbox_stores(
            swarm,
            peer,
            recipient,
            &envelopes,
            pending_relay,
            pending_relay_gates,
            store_track,
            &handoff,
            write_grants.get(&recipient),
        );
    }
}

fn query_relay_mailbox(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    _local_key: &libp2p::identity::Keypair,
    local_peer_id: PeerId,
    bootstrap_peer_ids: &HashSet<PeerId>,
    last_query_at: &mut Option<Instant>,
    pending_challenges: &mut HashSet<libp2p::request_response::OutboundRequestId>,
    pending_direct_queries: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        PeerId,
    >,
) -> bool {
    const MIN_GAP: Duration = Duration::from_millis(750);
    if last_query_at.is_some_and(|t| t.elapsed() < MIN_GAP) {
        return false;
    }
    let boot: Vec<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| bootstrap_peer_ids.contains(p) && !onion_rt_is_relay_peer(*p))
        .collect();
    let peers: Vec<PeerId> = if !boot.is_empty() {
        boot
    } else {
        swarm
            .connected_peers()
            .copied()
            .filter(|p| *p != local_peer_id)
            .collect()
    };
    // Если нет bootstrap или соседних пиров - пытаемся через ANY connected peers (включая relay)
    let peers_to_query = if peers.is_empty() {
        swarm.connected_peers().copied().collect::<Vec<_>>()
    } else {
        peers
    };
    let connected_set: HashSet<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| !onion_rt_is_relay_peer(*p))
        .collect();
    let onion_targets =
        onion_rt_mailbox_targets(&connected_set, bootstrap_peer_ids, local_peer_id);
    let onion_target_set: HashSet<PeerId> = onion_targets.iter().copied().collect();
    if peers_to_query.is_empty() && onion_targets.is_empty() {
        return false;
    }
    // Диспетчер (bootstrap) отдаёт слот PeerId на прямой OfflineMailboxQuery { recipient }
    // когда до него нет 2+/3-хопного onion-маршрута (например, 1 нода в сети).
    // При наличии 2+ живых нод с v2-дескрипторами опрашиваем ящики по onion:
    // MailboxChallengeRequest → подпись → OfflineMailboxQuery.
    let (boot, neighbours): (Vec<PeerId>, Vec<PeerId>) = peers_to_query
        .into_iter()
        .partition(|p| bootstrap_peer_ids.contains(p));
    let mut sent = false;
    let direct_boot: Vec<PeerId> = boot
        .into_iter()
        .filter(|p| !onion_target_set.contains(p))
        .collect();
    if !direct_boot.is_empty() {
        let packet = V1Packet::OfflineMailboxQuery {
            recipient: local_peer_id.to_string(),
            ts: 0,
            nonce: [0u8; 32],
            sig: Vec::new(),
        };
<<<<<<< HEAD
        for peer in direct_boot {
=======
        for peer in boot {
            // Не плодим параллельные OfflineMailboxQuery к той же ноде, пока
            // предыдущий запрос ещё в полёте (при нагрузке это забивает yamux и даёт Timeout).
            if pending_direct_queries.values().any(|p| *p == peer) {
                continue;
            }
<<<<<<< HEAD
=======
>>>>>>> master
>>>>>>> onion_fix
            let short = peer.to_string();
            debug!(
                "[mailbox] 📨 OfflineMailboxQuery → {}",
                &short[..8.min(short.len())]
            );
            let rid = rr_send(swarm, &peer, packet.clone());
            pending_direct_queries.insert(rid, peer);
            sent = true;
        }
    }
    for dest in onion_targets {
        if !mailbox_onion_can_query(dest) {
            continue;
        }
        let req = V1Packet::MailboxChallengeRequest {
            recipient: local_peer_id.to_string(),
        };
        if let Some(rid) = send_v1_to_peer(swarm, dest, req) {
            if let Some(token) = mailbox_onion_rr_token(&rid) {
                mailbox_onion_insert(token, MailboxOnionWait::Challenge { dest });
                mailbox_onion_mark_queried(dest);
                let short = dest.to_string();
                debug!(
                    "[mailbox] 🧅 MailboxChallengeRequest → {}",
                    &short[..8.min(short.len())]
                );
                sent = true;
            }
        }
    }
    // Ящик может лежать и на соседе: отправитель всегда кладёт копию в свой
    // `relay_mailbox` (`RelayMailbox::merge`) и отдаёт её только после
    // одноразового challenge и подписи владельца. Раньше при подключённой
    // ноде этот ящик не опрашивался вообще, и письмо оставалось там до истечения.
    for peer in neighbours {
        let request_id = rr_send(
            swarm,
            &peer,
            V1Packet::MailboxChallengeRequest {
                recipient: local_peer_id.to_string(),
            },
        );
        pending_challenges.insert(request_id);
        sent = true;
    }
    if sent {
        *last_query_at = Some(Instant::now());
    }
    sent
}

fn query_relay_mailbox_with_bootstraps(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_key: &libp2p::identity::Keypair,
    local_peer_id: PeerId,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    last_query_at: &mut Option<Instant>,
    pending_challenges: &mut HashSet<libp2p::request_response::OutboundRequestId>,
    pending_direct_queries: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        PeerId,
    >,
) -> bool {
    dial_missing_bootstraps(swarm, bootstrap_peer_ids, void_bootstraps);
    query_relay_mailbox(
        swarm,
        local_key,
        local_peer_id,
        bootstrap_peer_ids,
        last_query_at,
        pending_challenges,
        pending_direct_queries,
    )
}

async fn remember_peer_prekey(
    peer_prekeys: &mut HashMap<PeerId, [u8; 32]>,
    event_tx: &mpsc::Sender<NetworkEvent>,
    peer: PeerId,
    public_key: [u8; 32],
) {
    let changed = peer_prekeys.get(&peer) != Some(&public_key);
    peer_prekeys.insert(peer, public_key);
    if changed {
        let _ = event_tx
            .send(NetworkEvent::PeerPrekey { peer, public_key })
            .await;
    }
}

#[derive(NetworkBehaviour)]
struct ChatBehaviour {
    request_response: libp2p::request_response::Behaviour<crate::rr_codec::ChatCodec>,
    /// Отдельный sub-протокол для передачи файлов (/void/file/1.0.0).
    file_rr: libp2p::request_response::json::Behaviour<
        file_transfer::FilePacket,
        file_transfer::FilePacket,
    >,
    mdns: Toggle<mdns::tokio::Behaviour>,
    ping: ping::Behaviour,
    identify: identify::Behaviour,
    kad: kad::Behaviour<crate::kad_store::VoidKadStore>,
    relay: relay::client::Behaviour,
    /// По умолчанию выкл.: AutoNAT/DCUtR/UPnP открывают второй dial к bootstrap.
    dcutr: Toggle<dcutr::Behaviour>,
    autonat: Toggle<autonat::Behaviour>,
    upnp: Toggle<upnp::tokio::Behaviour>,
}
fn build_void_swarm(
    local_key: libp2p::identity::Keypair,
    void_bootstraps: &[Multiaddr],
    contact_seed_addrs: &[(PeerId, Multiaddr)],
) -> Result<libp2p::Swarm<ChatBehaviour>, String> {
    Ok(libp2p::SwarmBuilder::with_existing_identity(local_key)
        .with_tokio()
        .with_tcp(
            tcp::Config::default().nodelay(true),
            noise::Config::new,
            || {
                let mut config = yamux::Config::default();
                config.set_max_num_streams(512);
                config
            },
        )
        .map_err(|e| format!("with_tcp: {:?}", e))?
        .with_dns()
        .map_err(|e| format!("with_dns: {:?}", e))?
        .with_relay_client(noise::Config::new, || {
            let mut config = yamux::Config::default();
            config.set_max_num_streams(512);
            config
        })
        .map_err(|e| format!("with_relay_client: {:?}", e))?
        .with_behaviour(|key, relay_client| {
            let local_peer_id = key.public().to_peer_id();
            let _ = void_bootstraps;
            let _ = contact_seed_addrs;

            let kad_store = crate::kad_store::VoidKadStore::new(local_peer_id);
            let mut kad_config = kad::Config::new(StreamProtocol::new("/void/kad/1.0.0"));
            kad_config.set_periodic_bootstrap_interval(Some(Duration::from_secs(5 * 60)));
            kad_config.set_query_timeout(Duration::from_secs(15));
            // Manual: add_address при сборке swarm сразу вставляет bootstrap в
            // k-bucket → Kademlia сама делает bootstrap() и второй TCP рядом
            // с нашим dial; оба закрываются yamux Closed за 1 мс.
            kad_config.set_kbucket_inserts(kad::BucketInserts::Manual);
            let mut kad = kad::Behaviour::with_config(local_peer_id, kad_store, kad_config);
            kad.set_mode(Some(libp2p::kad::Mode::Server));
            // Адреса в DHT — только после живого TCP (Identify).

            let rr_config = libp2p::request_response::Config::default()
                .with_request_timeout(Duration::from_secs(60))
                .with_max_concurrent_streams(256);
            let rr_protocol = libp2p::StreamProtocol::new("/void/chat/1.0.0");
            // Полевые лимиты (ct / ciphertext / Store) режут логический размер.
            // Поток по-прежнему: запрос 4 МиБ, ответ 16 МиБ. JSON или CBOR.
            let rr_codec = crate::rr_codec::ChatCodec::new();
            let rr_behaviour =
                libp2p::request_response::Behaviour::with_codec(
                    rr_codec,
                    [(rr_protocol, libp2p::request_response::ProtocolSupport::Full)],
                    rr_config.clone(),
                );

            let file_rr_config = libp2p::request_response::Config::default()
                .with_request_timeout(Duration::from_secs(300))
                .with_max_concurrent_streams(256);
            let file_rr_protocol = libp2p::StreamProtocol::new(file_transfer::FILE_PROTOCOL_ID);
            let file_rr_behaviour = libp2p::request_response::json::Behaviour::<
                file_transfer::FilePacket,
                file_transfer::FilePacket,
            >::new(
                [(
                    file_rr_protocol,
                    libp2p::request_response::ProtocolSupport::Full,
                )],
                file_rr_config,
            );

            let mdns: Toggle<mdns::tokio::Behaviour> = if std::env::var("VOID_DISABLE_MDNS").is_ok() {
                Toggle::from(None)
            } else {
                let b = mdns::tokio::Behaviour::new(mdns::Config::default(), local_peer_id)
                    .map_err(|e| -> Box<dyn std::error::Error + Send + Sync> { Box::new(e) })?;
                Toggle::from(Some(b))
            };

            let nat_on = std::env::var("VOID_ENABLE_NAT")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);

            Ok(ChatBehaviour {
                request_response: rr_behaviour,
                file_rr: file_rr_behaviour,
                mdns,
                ping: ping::Behaviour::new(
                    ping::Config::new()
                        .with_interval(Duration::from_secs(20))
                        .with_timeout(Duration::from_secs(40)),
                ),
                identify: identify::Behaviour::new(
                    identify::Config::new("/void/v1".into(), key.public())
                        .with_push_listen_addr_updates(true),
                ),
                kad,
                relay: relay_client,
                dcutr: Toggle::from(nat_on.then(|| dcutr::Behaviour::new(local_peer_id))),
                autonat: Toggle::from(
                    nat_on.then(|| autonat::Behaviour::new(local_peer_id, Default::default())),
                ),
                upnp: Toggle::from(nat_on.then(upnp::tokio::Behaviour::default)),
            })
        })
        .map_err(|e| format!("with_behaviour: {:?}", e))?
        .with_swarm_config(|c| {
            // Bound idle so half-open / zombie peers (Mac shows online, Windows not)
            // get dropped; ping (20s/40s) should close sooner on real failures.
            c.with_idle_connection_timeout(Duration::from_secs(1200))
                .with_per_connection_event_buffer_size(256)
        })
        .build())
}

fn cbor_peers() -> &'static Mutex<HashSet<PeerId>> {
    static PEERS: OnceLock<Mutex<HashSet<PeerId>>> = OnceLock::new();
    PEERS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn queue_cap_peers() -> &'static Mutex<HashSet<PeerId>> {
    static PEERS: OnceLock<Mutex<HashSet<PeerId>>> = OnceLock::new();
    PEERS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn queue_offer_due() -> &'static Mutex<HashSet<PeerId>> {
    static DUE: OnceLock<Mutex<HashSet<PeerId>>> = OnceLock::new();
    DUE.get_or_init(|| Mutex::new(HashSet::new()))
}

fn mls_cap_peers() -> &'static Mutex<HashSet<PeerId>> {
    static PEERS: OnceLock<Mutex<HashSet<PeerId>>> = OnceLock::new();
    PEERS.get_or_init(|| Mutex::new(HashSet::new()))
}

pub(crate) fn peer_has_mls(peer: PeerId) -> bool {
    mls_cap_peers().lock().expect("mls peers").contains(&peer)
}

fn peer_has_queues(peer: PeerId) -> bool {
    queue_cap_peers()
        .lock()
        .expect("queue peers")
        .contains(&peer)
}

fn note_peer_wire(peer: PeerId, caps: u32) {
    let mut set = cbor_peers().lock().expect("cbor peers");
    if crate::protocol::both_announce_cbor(crate::protocol::HELLO_CAPS, caps) {
        set.insert(peer);
    } else {
        set.remove(&peer);
    }
    let mut queues = queue_cap_peers().lock().expect("queue peers");
    if caps & crate::protocol::HELLO_CAP_QUEUES != 0 {
        queues.insert(peer);
        queue_offer_due().lock().expect("queue due").insert(peer);
    } else {
        queues.remove(&peer);
    }
    let mut mls = mls_cap_peers().lock().expect("mls peers");
    if caps & crate::protocol::HELLO_CAP_MLS != 0 {
        mls.insert(peer);
    } else {
        mls.remove(&peer);
    }
}

fn forget_peer_wire(peer: PeerId) {
    cbor_peers().lock().expect("cbor peers").remove(&peer);
    queue_cap_peers().lock().expect("queue peers").remove(&peer);
    mls_cap_peers().lock().expect("mls peers").remove(&peer);
}

fn wire_out(peer: &PeerId, packet: V1Packet) -> crate::rr_codec::WireMsg {
    let cbor = cbor_peers().lock().expect("cbor peers").contains(peer);
    crate::rr_codec::WireMsg { packet, cbor }
}

fn rr_send(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    peer: &PeerId,
    packet: V1Packet,
) -> libp2p::request_response::OutboundRequestId {
    swarm
        .behaviour_mut()
        .request_response
        .send_request(peer, wire_out(peer, packet))
}

struct ReplySlot {
    channel: Option<libp2p::request_response::ResponseChannel<crate::rr_codec::WireMsg>>,
    cbor: bool,
}

impl ReplySlot {
    fn take(
        &mut self,
    ) -> Option<libp2p::request_response::ResponseChannel<crate::rr_codec::WireMsg>> {
        self.channel.take()
    }
}

fn send_rr_response(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    ch: libp2p::request_response::ResponseChannel<crate::rr_codec::WireMsg>,
    cbor: bool,
    packet: V1Packet,
) {
    let _ = swarm.behaviour_mut().request_response.send_response(
        ch,
        crate::rr_codec::WireMsg { packet, cbor },
    );
}

fn send_v1_to_peer(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    dest: PeerId,
    packet: V1Packet,
) -> Option<libp2p::request_response::OutboundRequestId> {
    if is_mailbox_onion_packet(&packet) {
        if let Some((hops, local)) = onion_rt_mailbox_hops(dest, swarm.connected_peers().copied())
        {
            let mut token = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut token);
            let use_cbor = peer_supports_mbox_cbor(dest);
            let wrapped = if use_cbor {
                wrap_mailbox_onion_cbor(&hops, dest, &packet, token, local)
            } else {
                wrap_mailbox_onion(&hops, dest, &packet, token, local)
            };
            if let Some(onion) = wrapped {
                let first = hops[0].0;
                debug!(
                    "🧅 mailbox onion {} hop(s) → {} via {}",
                    hops.len(),
                    &dest.to_string()[..8.min(dest.to_string().len())],
                    &first.to_string()[..8.min(first.to_string().len())]
                );
                let hop_ids: Vec<PeerId> = hops.iter().map(|(peer, _)| *peer).collect();
                onion_rt_note("out", dest, &hop_ids);
                let req_id = rr_send(swarm, &first, onion);
                onion_mark_outbound(req_id);
                mailbox_onion_bind_rr(req_id, token);
                return Some(req_id);
            }
            warn!(
                "VOID: mailbox onion к {} не влез в бакет",
                &dest.to_string()[..8.min(dest.to_string().len())]
            );
            onion_rt_note("blocked", dest, &[]);
            return None;
        }
    }
    let dest_connected = swarm.is_connected(&dest);
    let may_onion = packet_may_use_onion(&packet);
    // Крупные Encrypted (file/voice чанки) по живому каналу — без onion (раздувание JSON).
    let snapshot = if may_onion || !dest_connected {
        onion_rt_hops_for(dest, swarm.connected_peers().copied())
    } else {
        None
    };
    if let Some((hops, local, v2)) = snapshot {
        if let Some(onion) = wrap_onion_packet(&hops, local, dest, packet.clone(), v2) {
            let first = hops[0].0;
            debug!(
                "🧅 onion {} hop(s) → {} via {}",
                hops.len(),
                &dest.to_string()[..8.min(dest.to_string().len())],
                &first.to_string()[..8.min(first.to_string().len())]
            );
            if !matches!(packet, V1Packet::Ack) {
                let hop_ids: Vec<PeerId> = hops.iter().map(|(p, _)| *p).collect();
                onion_rt_note("out", dest, &hop_ids);
            }
            let req_id = rr_send(swarm, &first, onion);
            onion_mark_outbound(req_id);
            return Some(req_id);
        }
        // wrap не вышел — не откатываемся на прямой Encrypted/Hello (В-3).
        if matches!(packet, V1Packet::Encrypted { .. } | V1Packet::Hello { .. })
            && !dest_connected
        {
            warn!(
                "VOID: onion wrap к {} не удался — прямую отправку не делаю",
                &dest.to_string()[..8.min(dest.to_string().len())]
            );
            onion_rt_note("blocked", dest, &[]);
            return None;
        }
    }
    if matches!(packet, V1Packet::Encrypted { .. }) {
        onion_rt_note("direct", dest, &[]);
    }
    Some(rr_send(swarm, &dest, packet))
}

enum MailboxOnionIn {
    NotMailbox,
    Handled,
    StoreAck {
        dest: PeerId,
        recipient: PeerId,
        message_id: String,
    },
    Deliver(Vec<OfflineEnvelope>),
}

fn settle_mailbox_onion_plain(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_key: &libp2p::identity::Keypair,
    local_peer_id: PeerId,
    plain: &[u8],
) -> MailboxOnionIn {
    let Some((packet, route)) = decode_v2_mailbox(plain) else {
        return MailboxOnionIn::NotMailbox;
    };
    let Some(wait) = mailbox_onion_take_token(&route.token) else {
        return MailboxOnionIn::Handled;
    };
    match (wait, packet) {
        (
            MailboxOnionWait::Store {
                handoff,
                message_id,
                dest,
                recipient,
                ..
            },
            V1Packet::Ack,
        ) => {
            if let Some(h) = handoff {
                h.note_store_ack(&message_id);
            }
            MailboxOnionIn::StoreAck {
                dest,
                recipient,
                message_id,
            }
        }
        (MailboxOnionWait::Store { handoff, .. }, _) => {
            if let Some(h) = handoff {
                h.note_fail();
            }
            MailboxOnionIn::Handled
        }
        (
            MailboxOnionWait::Challenge { dest },
            V1Packet::MailboxChallenge { nonce, ts },
        ) => {
            if let Some(sig) = sign_mailbox_query(local_key, &local_peer_id, ts, &nonce) {
                let query = V1Packet::OfflineMailboxQuery {
                    recipient: local_peer_id.to_string(),
                    ts,
                    nonce,
                    sig,
                };
                if let Some(rid) = send_v1_to_peer(swarm, dest, query) {
                    if let Some(token) = mailbox_onion_rr_token(&rid) {
                        mailbox_onion_insert(token, MailboxOnionWait::Query { dest });
                        let short = dest.to_string();
                        debug!(
                            "[mailbox] 🧅 OfflineMailboxQuery → {}",
                            &short[..8.min(short.len())]
                        );
                    }
                }
            }
            MailboxOnionIn::Handled
        }
        (
            MailboxOnionWait::Query { dest },
            V1Packet::OfflineMailboxDeliver { envelopes },
        ) if !envelopes.is_empty() => {
            mailbox_onion_reset_query_cooldown(dest);
            // Сразу конвейерим следующий опрос этого же ящика без ожидания
            // 500ms + mailbox_tick + MIN_GAP, пока ящик не вернёт пустой Ack.
            let req = V1Packet::MailboxChallengeRequest {
                recipient: local_peer_id.to_string(),
            };
            if let Some(rid) = send_v1_to_peer(swarm, dest, req) {
                if let Some(token) = mailbox_onion_rr_token(&rid) {
                    mailbox_onion_insert(token, MailboxOnionWait::Challenge { dest });
                    mailbox_onion_mark_queried(dest);
                    let short = dest.to_string();
                    debug!(
                        "[mailbox] 🧅 MailboxChallengeRequest → {} (добор)",
                        &short[..8.min(short.len())]
                    );
                }
            }
            MailboxOnionIn::Deliver(envelopes)
        }
        (MailboxOnionWait::Query { dest }, V1Packet::Ack) => {
            let short = dest.to_string();
            debug!(
                "[mailbox] 📭 🧅 Ack от {}: слот пуст",
                &short[..8.min(short.len())]
            );
            MailboxOnionIn::Handled
        }
        _ => MailboxOnionIn::Handled,
    }
}

fn rr_reply(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    channel: &mut ReplySlot,
    onion_reply: Option<PeerId>,
    packet: V1Packet,
) {
    if onion_reply.is_some() && matches!(packet, V1Packet::Ack) {
        let _ = channel.take();
        return;
    }
    if let Some(dest) = onion_reply {
        let _ = channel.take();
        let _ = send_v1_to_peer(swarm, dest, packet);
        return;
    }
    if let Some(ch) = channel.take() {
        send_rr_response(swarm, ch, channel.cbor, packet);
    }
}

async fn send_encrypted_chat_payload(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outbound_msg_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, String, Vec<u8>),
    >,
    outbound_delete_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, Vec<String>),
    >,
    event_tx: &mpsc::Sender<NetworkEvent>,
    peer: PeerId,
    json_data: Vec<u8>,
    delete_track_ids: Option<&[String]>,
    now: &str,
) -> bool {
    let Some(session) = sessions.get_mut(&peer) else {
        return false;
    };
    let Ok((header, ciphertext)) = session.encrypt_payload(json_data.as_slice()) else {
        let _ = event_tx
            .send(NetworkEvent::Status(format!(
                "❌ E2EE: не удалось зашифровать сообщение для {}",
                &peer.to_string()[..8.min(peer.to_string().len())]
            )))
            .await;
        return false;
    };
    let packet = V1Packet::Encrypted { header, ciphertext };
    let Some(req_id) = send_v1_to_peer(swarm, peer, packet) else {
        return false;
    };
    if is_delete_command_json(json_data.as_slice()) || is_read_command_json(json_data.as_slice()) {
        let ids = delete_track_ids
            .map(|v| v.to_vec())
            .or_else(|| delete_command_message_ids(json_data.as_slice()))
            .unwrap_or_default();
        outbound_delete_requests.insert(req_id, (peer, ids));
    } else if is_delivered_command_json(json_data.as_slice()) {
        // Квитанция доставки: hop Ack не отслеживаем.
    } else if let Some(msg_id) = chat_message_id_from_json(json_data.as_slice()) {
        // Keep plaintext so Hello-вместо-Ack / OutFailure can requeue.
        outbound_msg_requests.insert(req_id, (peer, msg_id.clone(), json_data));
        let _ = event_tx
            .send(NetworkEvent::MessageOnWire {
                peer,
                message_id: msg_id,
            })
            .await;
    } else if let Some(ids) = read_command_message_ids(json_data.as_slice()) {
        let _ = event_tx
            .send(NetworkEvent::ReadReceiptSent {
                peer,
                message_ids: ids,
            })
            .await;
    }
    debug!(
        "[{}] 📨 E2EE: пакет отправлен пиру {}",
        now,
        &peer.to_string()[..8.min(peer.to_string().len())]
    );
    true
}

async fn send_e2ee_delivered_receipt(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outbound_msg_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, String, Vec<u8>),
    >,
    outbound_delete_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, Vec<String>),
    >,
    event_tx: &mpsc::Sender<NetworkEvent>,
    peer: PeerId,
    message_id: &str,
    now: &str,
) {
    if message_id.is_empty() {
        return;
    }
    let Some(json) = build_delivered_receipt_json(&[message_id.to_string()]) else {
        return;
    };
    let _ = send_encrypted_chat_payload(
        swarm,
        sessions,
        outbound_msg_requests,
        outbound_delete_requests,
        event_tx,
        peer,
        json,
        None,
        now,
    )
    .await;
}

fn send_e2ee_file_ctrl(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    peer: PeerId,
    packet: &file_transfer::FilePacket,
) -> bool {
    let Some(frame) = file_transfer::encode_e2ee_file_ctrl(packet) else {
        return false;
    };
    let Some(session) = sessions.get_mut(&peer) else {
        return false;
    };
    let Ok((header, ciphertext)) = session.encrypt_payload(&frame) else {
        return false;
    };
    let _ = send_v1_to_peer(
        swarm,
        peer,
        V1Packet::Encrypted { header, ciphertext },
    );
    true
}

fn requeue_pending_chat_json(
    pending_messages: &mut HashMap<PeerId, Vec<Vec<u8>>>,
    peer: PeerId,
    json: Vec<u8>,
) {
    let mid = chat_message_id_from_json(json.as_slice());
    let queue = pending_messages.entry(peer).or_default();
    if let Some(ref id) = mid {
        if queue
            .iter()
            .any(|b| chat_message_id_from_json(b.as_slice()).as_deref() == Some(id.as_str()))
        {
            return;
        }
    }
    queue.push(json);
}

struct PendingVoiceTransfer {
    path: String,
    transfer_id: [u8; 16],
}

struct PendingNamedFileTransfer {
    path: String,
    transfer_id: [u8; 16],
    filename: String,
    kind: file_transfer::FileKind,
}

async fn flush_pending_encrypted_messages(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outbound_msg_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, String, Vec<u8>),
    >,
    outbound_delete_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, Vec<String>),
    >,
    event_tx: &mpsc::Sender<NetworkEvent>,
    peer: PeerId,
    pending_messages: &mut HashMap<PeerId, Vec<Vec<u8>>>,
    now: &str,
) {
    let Some(buffered) = pending_messages.remove(&peer) else {
        return;
    };
    for data in buffered {
        let sent = send_encrypted_chat_payload(
            swarm,
            sessions,
            outbound_msg_requests,
            outbound_delete_requests,
            event_tx,
            peer,
            data.clone(),
            None,
            now,
        )
        .await;
        if !sent {
            requeue_pending_chat_json(pending_messages, peer, data);
        }
    }
}

fn put_e2ee_session(
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    session_established_at: &mut HashMap<PeerId, Instant>,
    peer: PeerId,
    session: crypto::SecureSession,
) {
    sessions.insert(peer, session);
    session_established_at.insert(peer, Instant::now());
    queue_offer_due().lock().expect("queue due").insert(peer);
}

fn drop_e2ee_session(
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    session_established_at: &mut HashMap<PeerId, Instant>,
    peer: PeerId,
) {
    sessions.remove(&peer);
    session_established_at.remove(&peer);
    session_drops().lock().expect("session drops").insert(peer);
}

fn session_drops() -> &'static Mutex<HashSet<PeerId>> {
    static DROPS: OnceLock<Mutex<HashSet<PeerId>>> = OnceLock::new();
    DROPS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn send_create_queue(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    local_peer_id: PeerId,
    queue: &crate::queue_mail::OwnedQueue,
    pending: &mut HashMap<libp2p::request_response::OutboundRequestId, (PeerId, bool)>,
    for_peer: PeerId,
) -> bool {
    let Some(sig) = crate::queue_mail::sign_create(queue) else {
        return false;
    };
    let packet = V1Packet::CreateQueue {
        queue_id: queue.queue_id,
        owner_pk: queue.owner.public().encode_protobuf(),
        write_token: queue.write_token,
        expiry: queue.expiry,
        sig,
    };
    let dests: Vec<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| {
            bootstrap_peer_ids.contains(p) && *p != local_peer_id && !onion_rt_is_relay_peer(*p)
        })
        .collect();
    if dests.is_empty() {
        queue_offer_due().lock().expect("queue due").insert(for_peer);
        return false;
    }
    for dest in dests {
        let rid = rr_send(swarm, &dest, packet.clone());
        pending.insert(rid, (for_peer, true));
    }
    true
}

/// Idempotently re-register all live contact queues (`owned` + `prev`) on a newly
/// connected bootstrap node so a node restart / PeerId change / added seed node
/// never leaves senders hitting rejected `QueueStore`s.
fn register_queues_on_bootstrap(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    dest: PeerId,
    owned: &HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    prev: &HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    pending: &mut HashMap<libp2p::request_response::OutboundRequestId, (PeerId, bool)>,
) {
    let now = crate::offline_mail::prekey_unix_now();
    for (for_peer, queue) in owned.iter().chain(prev.iter()) {
        if now >= queue.expiry {
            continue;
        }
        let Some(sig) = crate::queue_mail::sign_create(queue) else {
            continue;
        };
        let packet = V1Packet::CreateQueue {
            queue_id: queue.queue_id,
            owner_pk: queue.owner.public().encode_protobuf(),
            write_token: queue.write_token,
            expiry: queue.expiry,
            sig,
        };
        let rid = rr_send(swarm, &dest, packet);
        pending.insert(rid, (*for_peer, false));
    }
}

fn query_contact_queues(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_peer_id: PeerId,
    bootstrap_peer_ids: &HashSet<PeerId>,
    owned: &HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    prev: &HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    pending: &mut HashMap<libp2p::request_response::OutboundRequestId, (PeerId, [u8; 32])>,
) {
    let now = crate::offline_mail::prekey_unix_now();
    let ids: Vec<[u8; 32]> = owned
        .values()
        .chain(prev.values())
        .filter(|q| now < q.expiry)
        .map(|q| q.queue_id)
        .collect();
    if ids.is_empty() {
        return;
    }
    let dests: Vec<PeerId> = swarm
        .connected_peers()
        .copied()
        .filter(|p| {
            bootstrap_peer_ids.contains(p) && *p != local_peer_id && !onion_rt_is_relay_peer(*p)
        })
        .collect();
    for dest in dests {
        for &queue_id in &ids {
            if pending.values().any(|(d, q)| *d == dest && *q == queue_id) {
                continue;
            }
            let rid = rr_send(
                swarm,
                &dest,
                V1Packet::QueueChallengeRequest { queue_id },
            );
            pending.insert(rid, (dest, queue_id));
        }
    }
}

fn queue_peer_of(
    owned: &HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    prev: &HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    queue_id: &[u8; 32],
) -> Option<PeerId> {
    owned
        .iter()
        .chain(prev.iter())
        .find(|(_, q)| q.queue_id == *queue_id)
        .map(|(p, _)| *p)
}

fn note_queue_delivery(
    owned: &mut HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    prev: &mut HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    queue_id: &[u8; 32],
    n: u32,
    now: u64,
) {
    let Some(peer) = queue_peer_of(owned, prev, queue_id) else {
        return;
    };
    if let Some(q) = owned.get_mut(&peer) {
        if q.queue_id == *queue_id {
            q.stored = q.stored.saturating_add(n);
            if q.should_rotate(now) {
                queue_offer_due().lock().expect("queue due").insert(peer);
            }
            return;
        }
    }
    if let Some(q) = prev.get_mut(&peer) {
        if q.queue_id == *queue_id {
            q.stored = q.stored.saturating_add(n);
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn maintain_contact_queues(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    owned_queues: &mut HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    prev_queues: &mut HashMap<PeerId, crate::queue_mail::OwnedQueue>,
    write_grants: &HashMap<PeerId, crate::queue_mail::QueueGrant>,
    queue_ready: &mut HashSet<PeerId>,
    queue_grant_sent: &mut HashSet<PeerId>,
    pending_queue_creates: &mut HashMap<libp2p::request_response::OutboundRequestId, (PeerId, bool)>,
    outbound_msg_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, String, Vec<u8>),
    >,
    outbound_delete_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, Vec<String>),
    >,
    event_tx: &mpsc::Sender<NetworkEvent>,
    local_peer_id: PeerId,
    bootstrap_peer_ids: &HashSet<PeerId>,
) {
    let now_unix = crate::offline_mail::prekey_unix_now();
    for peer in session_drops().lock().expect("session drops").drain() {
        queue_grant_sent.remove(&peer);
    }
    prev_queues.retain(|_, q| now_unix < q.expiry);
    let due: Vec<PeerId> = queue_offer_due()
        .lock()
        .expect("queue due")
        .drain()
        .collect();
    let mut peers: HashSet<PeerId> = due.into_iter().collect();
    for (peer, q) in owned_queues.iter() {
        if q.should_rotate(now_unix) || !queue_ready.contains(peer) {
            peers.insert(*peer);
        }
    }
    let now = chrono::Local::now().format("%H:%M:%S").to_string();
    for peer in peers {
        if !sessions.contains_key(&peer) || !peer_has_queues(peer) {
            continue;
        }
        if pending_queue_creates.values().any(|(p, is_new)| *p == peer && *is_new) {
            continue;
        }
        let rotate = owned_queues
            .get(&peer)
            .map(|q| q.should_rotate(now_unix))
            .unwrap_or(false);
        let missing = !owned_queues.contains_key(&peer);
        let stuck = owned_queues.contains_key(&peer) && !queue_ready.contains(&peer);
        if missing || rotate || stuck {
            if !missing {
                if queue_ready.contains(&peer) {
                    if let Some(old) = owned_queues.remove(&peer) {
                        prev_queues.insert(peer, old);
                    }
                } else {
                    owned_queues.remove(&peer);
                }
                queue_ready.remove(&peer);
                queue_grant_sent.remove(&peer);
            }
            let queue = crate::queue_mail::OwnedQueue::create(now_unix);
            if send_create_queue(
                swarm,
                bootstrap_peer_ids,
                local_peer_id,
                &queue,
                pending_queue_creates,
                peer,
            ) {
                owned_queues.insert(peer, queue);
            }
            continue;
        }
        if queue_ready.contains(&peer) && !queue_grant_sent.contains(&peer) {
            let Some(queue) = owned_queues.get(&peer) else {
                continue;
            };
            let grant = queue.grant();
            let Some(json) = crate::protocol::build_queue_grant_json(
                grant.queue_id,
                grant.write_token,
                grant.expiry,
            ) else {
                continue;
            };
            let sent = send_encrypted_chat_payload(
                swarm,
                sessions,
                outbound_msg_requests,
                outbound_delete_requests,
                event_tx,
                peer,
                json,
                None,
                &now,
            )
            .await;
            if sent {
                queue_grant_sent.insert(peer);
                let record = crate::queue_mail::ContactQueueRecord::assemble(
                    owned_queues.get(&peer),
                    prev_queues.get(&peer),
                    write_grants.get(&peer),
                );
                let _ = event_tx
                    .send(NetworkEvent::ContactQueueUpdated { peer, record })
                    .await;
            }
        }
    }
}

fn e2ee_session_is_fresh(
    session_established_at: &HashMap<PeerId, Instant>,
    peer: PeerId,
) -> bool {
    session_established_at
        .get(&peer)
        .map(|t| t.elapsed() < Duration::from_secs(2))
        .unwrap_or(false)
}

fn voice_transfer_stale(t: &file_transfer::OutgoingTransfer) -> Duration {
    let bps = if t.is_relay {
        file_transfer::RELAY_RATE_LIMIT_BPS
    } else {
        512 * 1024
    };
    let xfer_ms = t.total_size.saturating_mul(1000) / bps;
    let margin = if t.accepted { 15_000 } else { 45_000 };
    Duration::from_millis(xfer_ms.saturating_add(margin).max(30_000).min(600_000))
}

const VOICE_OFFER_RESEND: Duration = Duration::from_secs(12);

async fn resend_voice_offer(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outgoing_transfers: &mut HashMap<[u8; 16], file_transfer::OutgoingTransfer>,
    transfer_id: [u8; 16],
    recipient: PeerId,
) {
    let Some(t) = outgoing_transfers.get(&transfer_id) else {
        return;
    };
    if t.accepted || t.next_chunk > 0 {
        return;
    }
    let offer = t.build_offer();
    let _ = send_e2ee_file_ctrl(swarm, sessions, recipient, &offer);
    if swarm.is_connected(&recipient) {
    swarm
        .behaviour_mut()
        .file_rr
        .send_request(&recipient, offer);
    }
    if let Some(t) = outgoing_transfers.get_mut(&transfer_id) {
        t.last_chunk_at = Instant::now();
    }
    crate::voice::voice_log(&format!(
        "voice re-offer {}",
        transfer_id_to_hex(&transfer_id)
    ));
}

async fn start_voice_file_transfer(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outgoing_transfers: &mut HashMap<[u8; 16], file_transfer::OutgoingTransfer>,
    relay_peers: &HashSet<PeerId>,
    event_tx: &mpsc::Sender<NetworkEvent>,
    recipient: PeerId,
    path: &str,
    transfer_id: [u8; 16],
) {
    if let Some(existing) = outgoing_transfers.get(&transfer_id) {
        if existing.next_chunk >= existing.chunks.len() {
            return;
        }
        if !existing.accepted
            && existing.next_chunk == 0
            && existing.last_chunk_at.elapsed() >= VOICE_OFFER_RESEND
        {
            resend_voice_offer(
                swarm,
                sessions,
                outgoing_transfers,
                transfer_id,
                recipient,
            )
            .await;
            return;
        }
        let stale = voice_transfer_stale(existing);
        if existing.last_chunk_at.elapsed() < stale {
            return;
        }
        crate::voice::voice_log(&format!(
            "voice restart stale {}",
            transfer_id_to_hex(&transfer_id)
        ));
        outgoing_transfers.remove(&transfer_id);
    }
    match std::fs::read(path) {
        Err(e) => {
            crate::voice::voice_log(&format!(
                "voice send read fail {}: {e}",
                transfer_id_to_hex(&transfer_id)
            ));
            let _ = event_tx
                .send(NetworkEvent::Status(format!(
                    "❌ Не удалось прочитать голосовое «{}»: {}",
                    path, e
                )))
                .await;
        }
        Ok(data) => {
            let data = crate::metadata_strip::strip_metadata_for_send(
                &file_transfer::voice_filename(&transfer_id),
                file_transfer::FileKind::Audio,
                data,
            );
            let data = crate::wire_compress::pack_voice(&data);
            if data.len() as u64 > file_transfer::MAX_FILE_SIZE {
                let _ = event_tx
                    .send(NetworkEvent::Status(
                        "❌ Голосовое сообщение слишком большое".into(),
                    ))
                    .await;
            } else {
                let sha256 = file_transfer::hash_file(&data);
                let chunks = file_transfer::split_into_chunks(&data);
                let total_chunks = chunks.len() as u32;
                let total_size = data.len() as u64;
                let filename = file_transfer::voice_filename(&transfer_id);
                let file_kind = file_transfer::FileKind::Audio;
                let is_relay = relay_peers.contains(&recipient);
                let offer = file_transfer::FilePacket::Offer {
                    transfer_id,
                    filename: filename.clone(),
                    total_size,
                    total_chunks,
                    sha256,
                    kind: file_kind,
                };
                let _ = send_e2ee_file_ctrl(swarm, sessions, recipient, &offer);
                if swarm.is_connected(&recipient) {
                swarm
                    .behaviour_mut()
                    .file_rr
                    .send_request(&recipient, offer);
                }

                let transfer = file_transfer::OutgoingTransfer {
                    peer: recipient,
                    transfer_id,
                    filename: filename.clone(),
                    chunks,
                    next_chunk: 0,
                    total_size,
                    is_relay,
                    last_chunk_at: Instant::now(),
                    accepted: false,
                    chunk_inflight: false,
                    sha256,
                    kind: file_kind,
                };
                outgoing_transfers.insert(transfer_id, transfer);

                crate::voice::voice_log(&format!(
                    "voice offer {} -> {} ({} ch, {} B)",
                    transfer_id_to_hex(&transfer_id),
                    &recipient.to_string()[..8],
                    total_chunks,
                    total_size
                ));

                let _ = event_tx
                    .send(NetworkEvent::FileProgress {
                        transfer_id,
                        sent_chunks: 0,
                        total_chunks,
                        filename,
                        total_size,
                        is_outgoing: true,
                        peer: recipient,
                        kind: file_kind,
                    })
                    .await;
            }
        }
    }
}

async fn start_named_file_transfer(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outgoing_transfers: &mut HashMap<[u8; 16], file_transfer::OutgoingTransfer>,
    relay_peers: &HashSet<PeerId>,
    event_tx: &mpsc::Sender<NetworkEvent>,
    recipient: PeerId,
    path: &str,
    transfer_id: [u8; 16],
    filename: String,
    file_kind: file_transfer::FileKind,
    file_cache_key: &[u8; 32],
) {
    if outgoing_transfers.contains_key(&transfer_id) {
        return;
    }
    match file_transfer::read_cache_plain(std::path::Path::new(path), file_cache_key) {
        Err(e) => {
            let _ = event_tx
                .send(NetworkEvent::Status(format!(
                    "❌ Не удалось прочитать файл «{filename}»: {e}"
                )))
                .await;
        }
        Ok(data) => {
            let data = crate::metadata_strip::strip_metadata_for_send(&filename, file_kind, data);
            let data = crate::wire_compress::pack_file(&data, &filename);
            if data.len() as u64 > file_transfer::MAX_FILE_SIZE {
                let _ = event_tx
                    .send(NetworkEvent::Status(format!(
                        "❌ Файл слишком большой (> {} МБ)",
                        file_transfer::MAX_FILE_SIZE / 1024 / 1024
                    )))
                    .await;
                return;
            }
            let sha256 = file_transfer::hash_file(&data);
            let chunks = file_transfer::split_into_chunks(&data);
            let total_chunks = chunks.len() as u32;
            let total_size = data.len() as u64;
            let is_relay = relay_peers.contains(&recipient);
            let offer = file_transfer::FilePacket::Offer {
                transfer_id,
                filename: filename.clone(),
                total_size,
                total_chunks,
                sha256,
                kind: file_kind,
            };
            let _ = send_e2ee_file_ctrl(swarm, sessions, recipient, &offer);
            if swarm.is_connected(&recipient) {
            swarm
                .behaviour_mut()
                .file_rr
                .send_request(&recipient, offer);
            }
            outgoing_transfers.insert(
                transfer_id,
                file_transfer::OutgoingTransfer {
                    peer: recipient,
                    transfer_id,
                    filename: filename.clone(),
                    chunks,
                    next_chunk: 0,
                    total_size,
                    is_relay,
                    last_chunk_at: Instant::now(),
                    accepted: false,
                    chunk_inflight: false,
                    sha256,
                    kind: file_kind,
                },
            );
            let _ = event_tx
                .send(NetworkEvent::FileProgress {
                    transfer_id,
                    sent_chunks: 0,
                    total_chunks,
                    filename,
                    total_size,
                    is_outgoing: true,
                    peer: recipient,
                    kind: file_kind,
                })
                .await;
        }
    }
}

async fn flush_pending_voice_transfers(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outgoing_transfers: &mut HashMap<[u8; 16], file_transfer::OutgoingTransfer>,
    relay_peers: &HashSet<PeerId>,
    event_tx: &mpsc::Sender<NetworkEvent>,
    peer: PeerId,
    pending_voice_transfers: &mut HashMap<PeerId, Vec<PendingVoiceTransfer>>,
) {
    let Some(queue) = pending_voice_transfers.remove(&peer) else {
        return;
    };
    for item in queue {
        start_voice_file_transfer(
            swarm,
            sessions,
            outgoing_transfers,
            relay_peers,
            event_tx,
            peer,
            &item.path,
            item.transfer_id,
        )
        .await;
    }
}

async fn flush_pending_named_files(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outgoing_transfers: &mut HashMap<[u8; 16], file_transfer::OutgoingTransfer>,
    relay_peers: &HashSet<PeerId>,
    event_tx: &mpsc::Sender<NetworkEvent>,
    peer: PeerId,
    pending_named_files: &mut HashMap<PeerId, Vec<PendingNamedFileTransfer>>,
    file_cache_key: &[u8; 32],
) {
    let Some(queue) = pending_named_files.remove(&peer) else {
        return;
    };
    for item in queue {
        start_named_file_transfer(
            swarm,
            sessions,
            outgoing_transfers,
            relay_peers,
            event_tx,
            peer,
            &item.path,
            item.transfer_id,
            item.filename,
            item.kind,
            file_cache_key,
        )
        .await;
    }
}

async fn flush_pending_read_receipts(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    sessions: &mut HashMap<PeerId, crypto::SecureSession>,
    outbound_msg_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, String, Vec<u8>),
    >,
    outbound_delete_requests: &mut HashMap<
        libp2p::request_response::OutboundRequestId,
        (PeerId, Vec<String>),
    >,
    event_tx: &mpsc::Sender<NetworkEvent>,
    peer: PeerId,
    pending_read_receipts: &mut HashMap<PeerId, Vec<Vec<String>>>,
    now: &str,
) {
    let Some(batches) = pending_read_receipts.remove(&peer) else {
        return;
    };
    for ids in batches {
        if ids.is_empty() {
            continue;
        }
        let Some(json_data) = crate::protocol::build_read_receipt_json(&ids) else {
            continue;
        };
        let _ = send_encrypted_chat_payload(
            swarm,
            sessions,
            outbound_msg_requests,
            outbound_delete_requests,
            event_tx,
            peer,
            json_data,
            Some(&ids),
            now,
        )
        .await;
    }
}

type PendingHandshake = (crypto::StaticSecret, void_session::kem::KemDk);

fn enable_peer_header_enc(session: &mut crypto::SecureSession, caps: u32) {
    if caps & crate::protocol::HELLO_CAP_HEADER_ENC != 0 {
        session.enable_header_enc();
    }
}

fn initiator_session(
    local_static: &crypto::StaticSecret,
    remote_static: &crypto::PublicKey,
    local_eph: crypto::StaticSecret,
    remote_eph: &crypto::PublicKey,
    kem_dk: &void_session::kem::KemDk,
    caps: u32,
    kem_ek: &[u8],
    kem_ct: &[u8],
    pq_sig: &[u8],
    signer: PeerId,
    recipient: PeerId,
    static_b: &[u8; 32],
    eph_b: &[u8; 32],
    ts: u64,
    nonce: &[u8; 16],
    transport_pubkey_pb: &[u8],
) -> Option<crypto::SecureSession> {
    let mut session = if caps & crate::protocol::HELLO_CAP_PQ != 0 {
        if kem_ct.len() != void_session::kem::CT_LEN
            || !crate::protocol::hello_pq_ok(
                signer,
                recipient,
                static_b,
                eph_b,
                ts,
                nonce,
                caps,
                kem_ek,
                kem_ct,
                pq_sig,
                transport_pubkey_pb,
            )
        {
            return None;
        }
        let ss = void_session::kem::decapsulate(kem_dk, kem_ct)?;
        crypto::SecureSession::new_initiator_kem(
            local_static,
            remote_static,
            local_eph,
            remote_eph,
            &ss,
        )
    } else {
        crypto::SecureSession::new_initiator(local_static, remote_static, local_eph, remote_eph)
    };
    enable_peer_header_enc(&mut session, caps);
    Some(session)
}

/// Нет живой E2EE к участнику группы: Hello если уже connected, иначе
/// circuit-dial как у `SendGroupSync` / `EnsureChatSession`. Без dial
/// `pending_messages` висит навсегда — групповые текст/файл не уходят.
async fn kick_group_peer_path(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_key: &libp2p::identity::Keypair,
    local_peer_id: PeerId,
    my_public_key: crypto::PublicKey,
    peer_id: PeerId,
    sessions: &HashMap<PeerId, crypto::SecureSession>,
    pending_handshakes: &mut HashMap<PeerId, PendingHandshake>,
    handshake_started: &mut HashMap<PeerId, Instant>,
    reconnect_targets: &mut HashMap<PeerId, Vec<Multiaddr>>,
    bootstrap_peer_ids: &HashSet<PeerId>,
    void_bootstraps: &[Multiaddr],
    now: &str,
) {
    if swarm.is_connected(&peer_id) {
        let _ = ensure_e2ee_handshake_started(
            swarm,
            local_key,
            local_peer_id,
            my_public_key,
            peer_id,
            sessions,
            pending_handshakes,
            handshake_started,
            now,
            false,
        )
        .await;
    } else {
        watch_contact_peer(
            reconnect_targets,
            peer_id,
            bootstrap_peer_ids,
            local_peer_id,
        );
        dial_peer_live_circuits(swarm, peer_id, void_bootstraps, false);
    }
}

/// Запускает E2EE Hello, если сессии ещё нет. `force` сбрасывает «зависший»
/// pending-handshake (например после DialFailure, когда пир был офлайн).
/// Без force повтор разрешён только если Hello «завис» дольше ~20 с —
/// иначе новый ephemeral ломает ответ на старый Hello.
///
/// Hello шлёт только сторона с меньшим PeerId. Если оба шлют сразу, responder
/// создаёт *новый* ephemeral в ответе, а initiator уже взял ephemeral из
/// входящего Hello — ratchet не сходится. Текст уходит в мёртвую сессию,
/// а file Offer (без ratchet) всё равно доходит.
async fn ensure_e2ee_handshake_started(
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    local_key: &libp2p::identity::Keypair,
    local_peer_id: PeerId,
    my_public_key: crypto::PublicKey,
    peer_id: PeerId,
    sessions: &HashMap<PeerId, crypto::SecureSession>,
    pending_handshakes: &mut HashMap<PeerId, PendingHandshake>,
    handshake_started: &mut HashMap<PeerId, Instant>,
    now: &str,
    force: bool,
) -> bool {
    if sessions.contains_key(&peer_id) {
        return false;
    }
    // Responder ждёт входящий Hello. `force` — только если initiator молчит
    // (decrypt fail / Hello-вместо-Ack), иначе снова simultaneous Hello.
    if local_peer_id > peer_id && !force {
        return false;
    }
    const STALE_HELLO: Duration = Duration::from_secs(8);
    let stale = handshake_started
        .get(&peer_id)
        .map(|t| t.elapsed() >= STALE_HELLO)
        .unwrap_or(false);
    if force || stale {
        pending_handshakes.remove(&peer_id);
        handshake_started.remove(&peer_id);
    } else if pending_handshakes.contains_key(&peer_id) {
        return false;
    }
    let ephem_secret = crypto::StaticSecret::random_from_rng(&mut rand::rngs::OsRng);
    let ephem_pub = crypto::PublicKey::from(&ephem_secret);
    let Some(hello) = build_v1_hello(
        local_key,
        local_peer_id,
        peer_id,
        my_public_key,
        ephem_pub,
        &[],
    ) else {
        debug!(
            "[{}] ❌ E2EE: не удалось подписать Hello для {}",
            now,
            &peer_id.to_string()[..8.min(peer_id.to_string().len())]
        );
        return false;
    };
    pending_handshakes.insert(peer_id, (ephem_secret, hello.kem_dk));
    handshake_started.insert(peer_id, Instant::now());
    let _ = send_v1_to_peer(swarm, peer_id, hello.packet);
    debug!(
        "[{}] 🤝 E2EE: Hello (+Ephem) → {}{}",
        now,
        &peer_id.to_string()[..8.min(peer_id.to_string().len())],
        if force || stale { " (повтор)" } else { "" }
    );
    true
}

fn send_delete_ack_response(
    session: &mut crypto::SecureSession,
    channel: libp2p::request_response::ResponseChannel<crate::rr_codec::WireMsg>,
    cbor: bool,
    swarm: &mut libp2p::Swarm<ChatBehaviour>,
    deleted: &[String],
    missing: &[String],
) -> Option<libp2p::request_response::ResponseChannel<crate::rr_codec::WireMsg>> {
    let Some(json) = build_delete_ack_json(deleted, missing) else {
        return Some(channel);
    };
    let Ok((header, ciphertext)) = session.encrypt_payload(json.as_slice()) else {
        return Some(channel);
    };
    send_rr_response(
        swarm,
        channel,
        cbor,
        V1Packet::Encrypted { header, ciphertext },
    );
    None
}

pub async fn run_chat_network(
    mut command_rx: mpsc::Receiver<UICommand>,
    event_tx: mpsc::Sender<NetworkEvent>,
    command_tx_for_mdns: mpsc::Sender<UICommand>,
    local_key: libp2p::identity::Keypair,
    local_static: crypto::StaticSecret,
    void_bootstraps: Vec<Multiaddr>,
    contact_seed_addrs: Vec<(PeerId, Multiaddr)>,
    chat_messages: SharedChatMessages,
    file_cache_key: [u8; 32],
) {
        let mut void_bootstraps = void_bootstraps;
        let mut sessions: HashMap<PeerId, crypto::SecureSession> = HashMap::new();
        let mut session_established_at: HashMap<PeerId, Instant> = HashMap::new();
        let mut last_hello_ts: HashMap<PeerId, u64> = HashMap::new();
        let mut last_peer_decrypted_at: HashMap<PeerId, Instant> = HashMap::new();
        let mut session_unacked_retries: HashMap<PeerId, u32> = HashMap::new();
        let mut last_dead_session_reset_at: HashMap<PeerId, Instant> = HashMap::new();
        let mut pending_handshakes: HashMap<PeerId, PendingHandshake> = HashMap::new();
        let mut handshake_started: HashMap<PeerId, Instant> = HashMap::new();
        let mut hello_replay = crate::hello_replay::HelloReplayCache::load();
        let mut pending_messages: HashMap<PeerId, Vec<Vec<u8>>> = HashMap::new();
        let mut pending_voice_transfers: HashMap<PeerId, Vec<PendingVoiceTransfer>> =
            HashMap::new();
        let mut pending_named_files: HashMap<PeerId, Vec<PendingNamedFileTransfer>> =
            HashMap::new();
        let mut pending_read_receipts: HashMap<PeerId, Vec<Vec<String>>> = HashMap::new();
        let my_public_key = crypto::PublicKey::from(&local_static);
        let my_public_key_bytes = my_public_key.to_bytes();
        let local_peer_id = local_key.public().to_peer_id();
        for ma in void_bootstraps.iter_mut() {
            if peer_id_from_multiaddr(ma) == Some(local_peer_id) {
                if let Some(tcp) = bootstrap_tcp_dial_addr(ma) {
                    *ma = tcp;
                }
            }
        }
        let mut peer_prekeys: HashMap<PeerId, [u8; 32]> = HashMap::new();
        // Проверенные ротируемые prekey контактов. Hello-static сюда не кладём.
        let mut seal_prekeys: HashMap<PeerId, [u8; 32]> = HashMap::new();
        let mut opk_sealed: HashSet<PeerId> = HashSet::new();
        let mut stored_mail_ids: HashMap<(PeerId, String), HashSet<PeerId>> = HashMap::new();
        let mut gossip_replied_peers: HashMap<PeerId, Instant> = HashMap::new();
                                let mut write_grants: HashMap<PeerId, crate::queue_mail::QueueGrant> = HashMap::new();
        let mut outbound_group_mls: HashMap<
            libp2p::request_response::OutboundRequestId,
            (PeerId, String),
        > = HashMap::new();
        let mut owned_queues: HashMap<PeerId, crate::queue_mail::OwnedQueue> = HashMap::new();
        let mut prev_queues: HashMap<PeerId, crate::queue_mail::OwnedQueue> = HashMap::new();
        let mut queue_grant_sent: HashSet<PeerId> = HashSet::new();
        let mut queue_ready: HashSet<PeerId> = HashSet::new();
        let mut pending_queue_creates: HashMap<
            libp2p::request_response::OutboundRequestId,
            (PeerId, bool),
        > = HashMap::new();
        let mut pending_queue_challenges: HashMap<
            libp2p::request_response::OutboundRequestId,
            (PeerId, [u8; 32]),
        > = HashMap::new();
        let mut pending_queue_queries: HashMap<
            libp2p::request_response::OutboundRequestId,
            [u8; 32],
        > = HashMap::new();
        let mut lan_store_rate = crate::relay_mailbox::StoreRateLimit::default();
        let mut lan_uploader_quota = crate::relay_mailbox::UploaderQuota::default();
        let mut pending_kad_mail: HashMap<kad::QueryId, MailboxKadOp> = HashMap::new();
        let mut relay_mail_store = RelayMailbox::load();
        let mut fetch_mailbox_after = Some(Instant::now());
        let mut last_mailbox_query_at: Option<Instant> = None;

        let _instance_lock = match crate::paths::acquire_instance_lock() {
            Ok(f) => f,
            Err(msg) => {
                warn!("{}", msg);
                let _ = event_tx.send(NetworkEvent::Status(format!("❌ {msg}"))).await;
                return;
            }
        };

        let mut swarm = match build_void_swarm(
            local_key.clone(),
            &void_bootstraps,
            &contact_seed_addrs,
        ) {
            Ok(s) => s,
            Err(msg) => {
                warn!("❌ Swarm: {}", msg);
                let _ = event_tx
                    .send(NetworkEvent::Status(format!(
                        "❌ Не удалось инициализировать сеть: {}",
                        msg
                    )))
                    .await;
                return;
            }
        };

        // Слушаем TCP. Сначала пробуем 50001 (согласно правилам файрвола).
        let tcp_addr: Multiaddr = match "/ip4/0.0.0.0/tcp/50001".parse() {
            Ok(a) => a,
            Err(_) => {
                let _ = event_tx
                    .send(NetworkEvent::Status(
                        "❌ Внутренняя ошибка: некорректный TCP multiaddr.".into(),
                    ))
                    .await;
                return;
            }
        };

        if let Err(e) = swarm.listen_on(tcp_addr.clone()) {
            warn!("TCP 50001 занят ({:?}) — вторая копия VOID?", e);
            let _ = event_tx
                .send(NetworkEvent::Status(
                    "❌ Порт 50001 занят. Закройте ВСЕ копии VOID (трей и Диспетчер задач) и запустите снова. Вторая копия с тем же ключом рвёт соединение с нодой.".into(),
                ))
                .await;
            return;
        }

        // QUIC listen на клиенте не нужен для входа на bootstrap (только TCP).
        // Параллельный QUIC+TCP к ноде рвёт TCP (ApplicationClosed / yamux Closed).

        let mut bootstrap_peer_ids = bootstrap_peer_ids_from(&void_bootstraps);
        // Только vault / ReloadBootstraps. Gossip от контакта сюда не пишет (В-2).
        let mut configured_bootstrap_ids = bootstrap_peer_ids.clone();
        let mut onion_keys: HashMap<PeerId, [u8; 32]> = HashMap::new();
        let mut onion_key_sigs: HashMap<PeerId, Vec<u8>> = HashMap::new();
        let mut onion_descs: HashMap<PeerId, crate::onion::HopDesc> = HashMap::new();
        // Hop'ы, объявившие `;onion=` в собственном Identify. Gossip сюда не пишет:
        // только им разрешено доставлять OnionDrop.
        let mut identified_onion_hops: HashSet<PeerId> = HashSet::new();
        onion_rt_set_keys(onion_keys.clone(), bootstrap_peer_ids.clone(), local_peer_id);
        onion_rt_set_hop_addrs(bootstrap_addrs_by_peer(&void_bootstraps));

        let startup_status = if void_bootstraps.is_empty() {
            let lan = if std::env::var("VOID_DISABLE_MDNS").is_ok() {
                "LAN: mDNS отключён (VOID_DISABLE_MDNS)."
            } else {
                "LAN: mDNS."
            };
            format!(
                "🚀 Запущен. Войдите в сеть через IP или добавьте bootstrap в vault. {}",
                lan
            )
        } else {
            let lan = if std::env::var("VOID_DISABLE_MDNS").is_ok() {
                "mDNS в LAN отключён"
            } else {
                "mDNS в LAN"
            };
            format!(
                "🚀 Запущен. VOID DHT: {} bootstrap-узл(ов) (без IPFS) + {}.",
                void_bootstraps.len(),
                lan
            )
        };
        let _ = event_tx.send(NetworkEvent::Status(startup_status)).await;
        let _ = event_tx
            .send(NetworkEvent::Status(
                "набор VOID-ноды 147.78.64.22:4001".into(),
            ))
            .await;
        ensure_void_node_dial(&mut swarm, &bootstrap_peer_ids);
        // Не start_providing / put_record до Identify: Kademlia сама наберёт
        // bootstrap вторым TCP и обе сессии сразу умрут.

        let mut peer_addrs: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
        let mut pending_dials: HashSet<PeerId> = HashSet::new();
        // ─── Файловый sub-протокол ──────────────────────────────────────────
        // Пиры, подключённые через relay (p2p-circuit). К ним применяется rate-limit.
        let mut relay_peers: HashSet<PeerId> = HashSet::new();
        // Bootstrap peers with confirmed Hop ReservationReqAccepted only.
        // listen_on Ok is NOT enough — without Hop Ack Mac is undialable via circuit.
        let mut relay_circuit_reserved: HashSet<PeerId> = HashSet::new();
        let mut relay_listen_attempt_at: HashMap<PeerId, Instant> = HashMap::new();
        // listen_on уже вызван, ждём ReservationReqAccepted (не спамим Reserve).
        let mut relay_hop_pending: HashSet<PeerId> = HashSet::new();
        let mut relay_hop_listeners: HashMap<PeerId, ListenerId> = HashMap::new();
        // Отложенный Hop: даём relay behaviour зарегистрировать direct conn.
        let mut hop_listen_after: HashMap<PeerId, Instant> = HashMap::new();
        let mut bootstrap_hop_addr: HashMap<PeerId, Multiaddr> = HashMap::new();
        let mut kad_bootstrap_after: Option<Instant> = None;
        // Consecutive ping failures → drop zombie after threshold (both chat peers and bootstraps).
        let mut peer_ping_fail_streak: HashMap<PeerId, u32> = HashMap::new();
        // Consecutive RR Timeout failures on a bootstrap (e.g. OfflineMailboxQuery) → drop zombie TCP.
        let mut bootstrap_rr_timeout_streak: HashMap<PeerId, u32> = HashMap::new();
        // Per-message OutFailure immediate-resend counter (prevents infinite 10s onion resend storms).
        let mut msg_outfail_retries: HashMap<String, u8> = HashMap::new();
        // Throttle contact dials when chasing via bootstrap circuit.
        let mut contact_dial_at: HashMap<PeerId, Instant> = HashMap::new();
        let mut outgoing_transfers: HashMap<[u8; 16], file_transfer::OutgoingTransfer> =
            HashMap::new();
        // Входящие передачи: transfer_id → состояние.
        let mut incoming_transfers: HashMap<[u8; 16], file_transfer::IncomingTransfer> =
            HashMap::new();
        let mut chunk_send_rr: usize = 0;
        // Ticker для отправки чанков (с учётом rate-limit на relay).
        let mut chunk_tick = tokio::time::interval(Duration::from_millis(20));
        // RequestId → (peer, msg_id, plaintext). Прямой RR Ack от пира = ✓.
        // Onion: hop Ack только снимает in-flight; ✓ — E2EE `delivered` (В-4).
        // Hello-handshake'ы сюда НЕ попадают.
        let mut outbound_msg_requests: HashMap<
            libp2p::request_response::OutboundRequestId,
            (PeerId, String, Vec<u8>),
        > = HashMap::new();
        let mut outbound_delete_requests: HashMap<
            libp2p::request_response::OutboundRequestId,
            (PeerId, Vec<String>),
        > = HashMap::new();
        // RequestId → (peer, transfer_id, chunk_index) для чанков файлов/голосовых,
        // отправленных через E2EE `/void/chat`. Без этого `OutboundFailure` для
        // потерянного чанка был неотличим от провалившегося Hello-хендшейка —
        // чанк считался «отправленным» навсегда, и получатель никогда не
        // собирал файл целиком (голосовые «зависали» без повтора).
        let mut outbound_chunk_requests: HashMap<
            libp2p::request_response::OutboundRequestId,
            (PeerId, [u8; 16], u32),
        > = HashMap::new();
        let mut outbound_mailbox_stores: MailboxStoreTrack = HashMap::new();
        let mut outbound_prekey_gets: OutboundPrekeyGets = HashMap::new();
        let mut outbound_prekey_puts: OutboundPrekeyPuts = HashMap::new();
        let mut outbound_prekey_self_checks: OutboundPrekeySelfChecks = HashMap::new();
        // Один статус на сессию: подтвердили ключ на ноде или пожаловались.
        let mut prekey_self_check_reported: Option<bool> = None;
        let mut pending_mailbox_challenges: HashSet<
            libp2p::request_response::OutboundRequestId,
        > = HashSet::new();
        // Прямой `OfflineMailboxQuery` к диспетчеру: чтобы отличить «ящик пуст»
        // (`Ack`) от «нода не ответила» (`OutFailure`) в логе.
        let mut pending_direct_mailbox_queries: HashMap<
            libp2p::request_response::OutboundRequestId,
            PeerId,
        > = HashMap::new();
        let mut lan_mailbox_challenges = ChallengeBook::new();
        let mut pending_relay = PendingRelayQueue::default();
        let mut pending_relay_gates: HashMap<(PeerId, PeerId), Arc<ActiveHandoff>> = HashMap::new();
        let mut dial_backoff: HashMap<PeerId, Instant> = HashMap::new();
        // Bootstrap PeerId → consecutive dial failures (for failover rotation).
        let mut bootstrap_fail_streak: HashMap<PeerId, u32> = HashMap::new();
        // Round-robin cursor into `void_bootstraps` after a bootstrap dial failure.
        let mut bootstrap_failover_idx: usize = 0;
        // Схлопываем подряд идущие `OutFailure` одному пиру: при отправке
        // сообщения без сессии мы шлём Hello + packet, и на DialFailure
        // оба улетают в лог дубликатом. Храним время последнего лога,
        // чтобы в UI и консоль ушло по одному «сообщение не доставлено».
        let mut last_rr_outfail: HashMap<PeerId, Instant> = HashMap::new();
        let mut local_listen_addrs: HashSet<Multiaddr> = HashSet::new();
        // Пиры-«seed», к которым мы дозвонились через JoinViaNode: после Identify запускаем DHT-bootstrap.
        let mut pending_seed_peers: HashSet<PeerId> = HashSet::new();
        let mut pending_seed_bare: bool = false;
        let mut bootstrap_identified: HashSet<PeerId> = HashSet::new();

        // ─── Автоматическое переподключение к контактам из vault ─────────────
        //
        // reconnect_targets: PeerId → список multiaddr (пополняется через Identify
        //   и DialPeer, чтобы использовать актуальные адреса после рестарта).
        // reconnect_queue:   PeerId → (когда_следующая_попытка, номер_попытки).
        //   Заполняется при ConnectionClosed; очищается при ConnectionEstablished.
        // Экспоненциальная выдержка: 5 с → 20 с → 60 с → 5 мин → 5 мин …
        let mut reconnect_targets: HashMap<PeerId, Vec<Multiaddr>> = {
            let mut m: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
            // Контакты из vault.
            for (pid, ma) in &contact_seed_addrs {
                m.entry(*pid).or_default().push(ma.clone());
            }
            // Bootstrap не кладём в reconnect_targets: redial_contact_hard
            // (PeerCondition::Always) открывает второй TCP и убивает первый.
            m
        };
        let mut reconnect_queue: HashMap<PeerId, (Instant, u32)> = HashMap::new();
        let mut reconnect_tick = tokio::time::interval(Duration::from_secs(5));
        reconnect_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut hop_tick = tokio::time::interval(Duration::from_millis(500));
        hop_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut provider_tick = tokio::time::interval(Duration::from_secs(10 * 60));
        provider_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut gossip_tick = tokio::time::interval(Duration::from_secs(2 * 60));
        gossip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut mailbox_tick = tokio::time::interval(Duration::from_millis(500));
        mailbox_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        // Первый tick() у interval сразу готов. Если обработать его до
        // swarm.select_next_some, стартовый dial ещё не зарегистрирован —
        // dial_missing_bootstraps открывает второй TCP, оба закрываются.
        reconnect_tick.tick().await;
        hop_tick.tick().await;
        mailbox_tick.tick().await;
        gossip_tick.tick().await;
        provider_tick.tick().await;
        chunk_tick.tick().await;

        republish_local_prekeys(
            &mut swarm,
            &local_key,
            local_peer_id,
            &bootstrap_peer_ids,
            &mut outbound_prekey_puts,
        );
        loop {
            tokio::select! {
                _ = mailbox_tick.tick() => {
                    maintain_contact_queues(
                        &mut swarm,
                        &mut sessions,
                        &mut owned_queues,
                        &mut prev_queues,
                        &write_grants,
                        &mut queue_ready,
                        &mut queue_grant_sent,
                        &mut pending_queue_creates,
                        &mut outbound_msg_requests,
                        &mut outbound_delete_requests,
                        &event_tx,
                        local_peer_id,
                        &bootstrap_peer_ids,
                    )
                    .await;
                    if let Some(deadline) = fetch_mailbox_after {
                        if Instant::now() >= deadline {
                            // RR-ящик до Hop забивает HOP-стримы. Ждём Hop Ack.
                            // Почта только с bootstrap-нод (RR), без DHT-ящика.
                            let sent = query_relay_mailbox_with_bootstraps(
                                &mut swarm,
                                &local_key,
                                local_peer_id,
                                &bootstrap_peer_ids,
                                &void_bootstraps,
                                &mut last_mailbox_query_at,
                                &mut pending_mailbox_challenges,
                                &mut pending_direct_mailbox_queries,
                            );
                            if sent {
                                query_contact_queues(
                                    &mut swarm,
                                    local_peer_id,
                                    &bootstrap_peer_ids,
                                    &owned_queues,
                                    &prev_queues,
                                    &mut pending_queue_challenges,
                                );
                                // При пустом ящике опрашиваем раз в 4 с, чтобы не забивать
                                // yamux-стримы на канале relay-circuit; при доставке батча
                                // обработчик сам ставит быстрый добор через 500 мс.
                                let gap = Duration::from_secs(4);
                                fetch_mailbox_after = Some(Instant::now() + gap);
                            }
                        }
                    }
                    // Возвращаем в pending_relay истёкшие по TTL onion Store-запросы,
                    // чтобы потерянный на hop чанк не пропадал навсегда.
                    for exp in mailbox_onion_take_expired_stores() {
                        let item_id = resolve_outer_item_id(&exp.env.message_id);
                        let already_stored = stored_mail_ids
                            .get(&(exp.recipient, item_id))
                            .is_some_and(|nodes| nodes.contains(&exp.dest));
                        if already_stored {
                            continue;
                        }
                        debug!(
                            "[mailbox] ↻ onion Store timeout msg {} → {} — повтор",
                            &exp.env.message_id[..8.min(exp.env.message_id.len())],
                            &exp.dest.to_string()[..8.min(exp.dest.to_string().len())]
                        );
                        pending_relay.enqueue(exp.dest, exp.recipient, vec![exp.env]);
                        if let Some(h) = exp.handoff {
                            pending_relay_gates.insert((exp.dest, exp.recipient), h);
                        }
                    }
                    // Постепенная доотправка throttled pending_relay (чтобы не ловить TooManyStreams).
                    for pid in pending_relay.relay_peer_ids() {
                        let in_flight = outbound_mailbox_stores
                            .values()
                            .filter(|e| e.dest == pid)
                            .count()
                            + mailbox_onion_inflight_stores(pid);
                        if in_flight >= MAX_INFLIGHT_MAILBOX_STORES_PER_DEST {
                            continue;
                        }
                        let can_send = swarm.is_connected(&pid)
                            || onion_rt_mailbox_hops(pid, swarm.connected_peers().copied())
                                .is_some();
                        if can_send {
                            flush_pending_relay_for_peer(
                                &mut swarm,
                                &mut pending_relay,
                                &mut pending_relay_gates,
                                &mut outbound_mailbox_stores,
                                pid,
                                &write_grants,
                            );
                        }
                    }
                }
                // ─── Tick: эпидемический обмен bootstrap-нодами (2 мин) ─────
                _ = gossip_tick.tick() => {
                    let addrs = bootstrap_gossip_strings(&void_bootstraps);
                    fanout_bootstrap_gossip(
                        &mut swarm,
                        local_peer_id,
                        &bootstrap_peer_ids,
                        addrs,
                        collect_onion_hints(&onion_keys, &onion_key_sigs, &void_bootstraps, &onion_descs),
                        None,
                    );
                }
                // ─── Tick: переподключение к контактам (5 с) ────────────────
                _ = reconnect_tick.tick() => {
                    let now = Instant::now();
                    let connected: HashSet<PeerId> = swarm.connected_peers().copied().collect();
                    let to_dial: Vec<(PeerId, Vec<Multiaddr>)> = reconnect_queue
                        .iter()
                        .filter(|(pid, (when, _))| now >= *when && !connected.contains(*pid))
                        .filter_map(|(pid, _)| {
                            reconnect_targets.get(pid).map(|addrs| (*pid, addrs.clone()))
                        })
                        .collect();

                    for (pid, addrs) in to_dial {
                        if bootstrap_peer_ids.contains(&pid) {
                            continue;
                        }
                        let _ = addrs;
                        let attempt = reconnect_queue
                            .get(&pid)
                            .map(|(_, a)| *a)
                            .unwrap_or(1);
                        debug!(
                            "🔄 Автореконнект: {} (circuit+LAN, попытка {}).",
                            &pid.to_string()[..8],
                            attempt
                        );
                        redial_contact_hard(
                            &mut swarm,
                            pid,
                            &reconnect_targets,
                            &void_bootstraps,
                        );
                    }
                    // Circuit к контактам — только после Hop Ack, иначе Reserve
                    // на том же TCP к ноде не доживает до Ack.
                    dial_unconnected_contacts(
                        &mut swarm,
                        &reconnect_targets,
                        &bootstrap_peer_ids,
                        &void_bootstraps,
                        &mut contact_dial_at,
                        Duration::from_secs(45),
                        !relay_circuit_reserved.is_empty(),
                    );
                    onion_rt_set_keys(
                        onion_keys.clone(),
                        bootstrap_peer_ids.clone(),
                        local_peer_id,
                    );
                    if !onion_keys.is_empty() {
                        let now_on = chrono::Local::now().format("%H:%M:%S").to_string();
                        let onion_hello: Vec<PeerId> = reconnect_targets
                            .keys()
                            .copied()
                            .filter(|p| {
                                !sessions.contains_key(p)
                                    && !bootstrap_peer_ids.contains(p)
                                    && *p != local_peer_id
                            })
                            .collect();
                        for pid in onion_hello {
                            let _ = ensure_e2ee_handshake_started(
                                &mut swarm,
                                &local_key,
                                local_peer_id,
                                my_public_key,
                                pid,
                                &sessions,
                                &mut pending_handshakes,
                                &mut handshake_started,
                                &now_on,
                                false,
                            )
                            .await;
                        }
                    }
                    // Тянем остальные VOID-ноды: резервация пира может быть не на
                    // той же, к которой мы уже подключены (bootstrap 1/6 → N/6).
                    dial_missing_bootstraps(
                        &mut swarm,
                        &bootstrap_peer_ids,
                        &void_bootstraps,
                    );
                    // Outbox mail waiting for bootstrap dial must not die with a
                    // single failed attempt — re-dial while the process is alive.
                    for pid in pending_relay.relay_peer_ids() {
                        if connected.contains(&pid) {
                            continue;
                        }
                        let addrs: Vec<Multiaddr> = void_bootstraps
                            .iter()
                            .filter(|ma| peer_id_from_multiaddr(ma) == Some(pid))
                            .cloned()
                            .collect();
                        if !addrs.is_empty() {
                            dial_bootstrap_direct(&mut swarm, pid, addrs);
                        }
                    }
                    // Сообщения, застрявшие в pending при живой E2EE (файлы уже ходят).
                    // Не раньше ~800 мс после Hello: иначе Encrypted прилетает
                    // initiator'у до его сессии → Hello-вместо-Ack → сброс ratchet.
                    let flush_peers: Vec<PeerId> = pending_messages
                        .iter()
                        .filter(|(p, q)| {
                            !q.is_empty()
                                && sessions.contains_key(p)
                                && session_established_at
                                    .get(p)
                                    .map(|t| t.elapsed() >= Duration::from_millis(800))
                                    .unwrap_or(false)
                        })
                        .map(|(p, _)| *p)
                        .collect();
                    if !flush_peers.is_empty() {
                        let now_flush =
                            chrono::Local::now().format("%H:%M:%S").to_string();
                        for peer in flush_peers {
                            flush_pending_encrypted_messages(
                                &mut swarm,
                                &mut sessions,
                                &mut outbound_msg_requests,
                                &mut outbound_delete_requests,
                                &event_tx,
                                peer,
                                &mut pending_messages,
                                &now_flush,
                            )
                            .await;
                        }
                    }
                }
                // ─── Tick: переобъявление себя в DHT (каждые 10 мин) ───────
                _ = provider_tick.tick() => {
                    publish_self_in_dht(&mut swarm.behaviour_mut().kad, local_peer_id);
                    republish_local_prekeys(
                        &mut swarm,
                        &local_key,
                        local_peer_id,
                        &bootstrap_peer_ids,
                        &mut outbound_prekey_puts,
                    );
                }
                // ─── Tick: отправка очередных чанков с rate-limit ───────────
                _ = chunk_tick.tick() => {
                    promote_pending_hop_if_due(
                        &mut swarm,
                        &bootstrap_peer_ids,
                        &bootstrap_hop_addr,
                        &mut relay_circuit_reserved,
                        &mut relay_hop_pending,
                        &mut hop_listen_after,
                        &relay_listen_attempt_at,
                        &event_tx,
                    );
                    const VOICE_OFFER_STALE: Duration = Duration::from_secs(90);
                    let voice_reoffer: Vec<([u8; 16], PeerId)> = outgoing_transfers
                        .iter()
                        .filter(|(_, t)| {
                            file_transfer::is_voice_filename(&t.filename)
                                && !t.accepted
                                && t.next_chunk == 0
                                && t.last_chunk_at.elapsed() >= VOICE_OFFER_RESEND
                        })
                        .map(|(id, t)| (*id, t.peer))
                        .collect();
                    for (tid, peer) in voice_reoffer {
                        resend_voice_offer(
                            &mut swarm,
                            &mut sessions,
                            &mut outgoing_transfers,
                            tid,
                            peer,
                        )
                        .await;
                    }

                    let stale_voice: Vec<[u8; 16]> = outgoing_transfers
                        .iter()
                        .filter(|(_, t)| {
                            file_transfer::is_voice_filename(&t.filename)
                                && !t.accepted
                                && t.next_chunk == 0
                                && t.last_chunk_at.elapsed() >= VOICE_OFFER_STALE
                        })
                        .map(|(id, _)| *id)
                        .collect();
                    for tid in stale_voice {
                        if let Some(t) = outgoing_transfers.remove(&tid) {
                            crate::voice::voice_log(&format!(
                                "voice offer stale, drop {}",
                                transfer_id_to_hex(&tid)
                            ));
                            let _ = event_tx
                                .send(NetworkEvent::FileError {
                                    transfer_id: tid,
                                    reason: format!(
                                        "Таймаут передачи «{}» — будет повтор",
                                        t.filename
                                    ),
                                })
                                .await;
                        }
                    }

                    let ready: Vec<[u8; 16]> = outgoing_transfers
                        .iter()
                        .filter(|(_, t)| t.ready_to_send())
                        .map(|(id, _)| *id)
                        .collect();
                    let to_send: Option<([u8; 16], u32, Vec<u8>, PeerId)> =
                        if ready.is_empty() {
                            None
                        } else {
                            chunk_send_rr = (chunk_send_rr + 1) % ready.len().max(1);
                            let tid = ready[chunk_send_rr % ready.len()];
                            outgoing_transfers.get(&tid).map(|t| {
                                let idx = t.next_chunk as u32;
                                let data = t.chunks[t.next_chunk].clone();
                                (tid, idx, data, t.peer)
                            })
                        };
                    if let Some((tid, chunk_idx, data, peer)) = to_send {
                        let frame =
                            file_transfer::encode_e2ee_file_chunk_frame(&tid, chunk_idx, &data);
                        let sent_request_id = sessions
                            .get_mut(&peer)
                            .and_then(|session| session.encrypt_payload(&frame).ok())
                            .and_then(|(header, ciphertext)| {
                                let pkt = V1Packet::Encrypted {
                                    header,
                                    ciphertext,
                                };
                                send_v1_to_peer(&mut swarm, peer, pkt)
                            });

                        if let Some(req_id) = sent_request_id {
                            outbound_chunk_requests.insert(req_id, (peer, tid, chunk_idx));
                            if let Some(t) = outgoing_transfers.get_mut(&tid) {
                                t.next_chunk += 1;
                                t.chunk_inflight = true;
                                t.last_chunk_at = Instant::now();
                            }
                            if let Some(t) = outgoing_transfers.get(&tid) {
                                let sent = t.next_chunk as u32;
                                let total = t.total_chunks();
                                let fname = t.filename.clone();
                                let sz = t.total_size;
                                let fkind = t.kind;
                                let _ = event_tx
                                    .send(NetworkEvent::FileProgress {
                                        transfer_id: tid,
                                        sent_chunks: sent,
                                        total_chunks: total,
                                        filename: fname,
                                        total_size: sz,
                                        is_outgoing: true,
                                        peer,
                                        kind: fkind,
                                    })
                                    .await;
                            }
                        } else {
                            debug!(
                                "⚠️ FILE: не удалось зашифровать чанк {} для {} (нет E2EE-сессии) — повторим.",
                                chunk_idx,
                                &peer.to_string()[..8]
                            );
                            // Подталкиваем хендшейк — иначе Accept есть, а чанки вечно стоят.
                            if swarm.is_connected(&peer) && !sessions.contains_key(&peer) {
                                let now_hs =
                                    chrono::Local::now().format("%H:%M:%S").to_string();
                                let _ = ensure_e2ee_handshake_started(
                                    &mut swarm,
                                    &local_key,
                                    local_peer_id,
                                    my_public_key,
                                    peer,
                                    &sessions,
                                    &mut pending_handshakes,
                                    &mut handshake_started,
                                    &now_hs,
                                    false,
                                )
                                .await;
                            }
                        }
                    }
                }
                cmd = command_rx.recv() => {
                    if let Some(c) = cmd {
                        match c {
                            UICommand::Dial(addr_str) => {
                                match addr_str.parse::<Multiaddr>() {
                                    Ok(addr) => {
                                        let _ = event_tx.send(NetworkEvent::Status(
                                            format!("📞 Подключаюсь к {}...", &addr_str[..addr_str.len().min(50)])
                                        )).await;
                                        let is_boot = void_bootstraps.iter().any(|b| {
                                            addr_endpoint_key(b) == addr_endpoint_key(&addr)
                                        });
                                        if is_boot {
                                            let pid = peer_id_from_multiaddr(&addr)
                                                .unwrap_or(local_peer_id);
                                            dial_bootstrap_direct(&mut swarm, pid, vec![addr]);
                                        } else {
                                            match swarm.dial(addr) {
                                                Ok(_) => {
                                                    let _ = event_tx.send(NetworkEvent::Status("⏳ Dial отправлен...".into())).await;
                                                }
                                                Err(e) => {
                                                    let _ = event_tx.send(NetworkEvent::Status(
                                                        format!("❌ Ошибка подключения: {}", e)
                                                    )).await;
                                                }
                                            }
                                        }
                                    }
                                    Err(e) => {
                                        let _ = event_tx.send(NetworkEvent::Status(
                                            format!("❌ Неверный адрес: {}", e)
                                        )).await;
                                    }
                                }
                            }
                            UICommand::SearchPeer(peer_id) => {
                                if peer_id == local_peer_id {
                                    let _ = event_tx
                                        .send(NetworkEvent::Status(
                                            "⚠ Подключение к своему PeerId бессмысленно.".into(),
                                        ))
                                        .await;
                                } else if bootstrap_peer_ids.contains(&peer_id) {
                                    let addrs: Vec<Multiaddr> = void_bootstraps
                                        .iter()
                                        .filter(|ma| peer_id_from_multiaddr(ma) == Some(peer_id))
                                        .cloned()
                                        .collect();
                                    dial_bootstrap_direct(&mut swarm, peer_id, addrs);
                                } else {
                                    watch_contact_peer(
                                        &mut reconnect_targets,
                                        peer_id,
                                        &bootstrap_peer_ids,
                                        local_peer_id,
                                    );
                                    // Сразу circuit через живой bootstrap —
                                    // иначе при пустой Kademlia ждём DHT и «не в сети»
                                    // зависает, пока собеседник сам не дозвонится.
                                    dial_peer_live_circuits(
                                        &mut swarm,
                                        peer_id,
                                        &void_bootstraps,
                                        false,
                                    );
                                    if let Some(addrs) = kad_local_addrs_for_peer(
                                        &mut swarm.behaviour_mut().kad,
                                        peer_id,
                                    ) {
                                        let _ = event_tx
                                            .send(NetworkEvent::Status(format!(
                                                "📍 Пир {} найден в локальной таблице Kademlia ({} адр.) — набор.",
                                                &peer_id.to_string()[..12],
                                                addrs.len()
                                            )))
                                            .await;
                                        let _ = command_tx_for_mdns.try_send(UICommand::DialPeer(
                                            peer_id,
                                            addrs,
                                        ));
                                    } else {
                                        let _ = event_tx.send(NetworkEvent::Status(
                                            format!("🔍 Запрос DHT: {}… (providers + closest)", &peer_id.to_string()[..16])
                                        )).await;
                                        let key = peer_dht_record_key(peer_id);
                                        swarm.behaviour_mut().kad.get_providers(key);
                                        swarm.behaviour_mut().kad.get_closest_peers(peer_id);
                                    }
                                }
                            }
                            UICommand::WatchContacts(peers) => {
                                for peer_id in peers {
                                    watch_contact_peer(
                                        &mut reconnect_targets,
                                        peer_id,
                                        &bootstrap_peer_ids,
                                        local_peer_id,
                                    );
                                }
                                // Не dial здесь: команда приходит в ту же миллисекунду, что
                                // стартовый bootstrap, и circuit открывает второй TCP.
                            }
                            UICommand::ForgetContact(peer_id) => {
                                reconnect_targets.remove(&peer_id);
                                reconnect_queue.remove(&peer_id);
                                contact_dial_at.remove(&peer_id);
                                pending_dials.remove(&peer_id);
                                if !bootstrap_peer_ids.contains(&peer_id) {
                                    let _ = swarm.disconnect_peer_id(peer_id);
                                }
                            }
                            UICommand::EnsureChatSession(peer_id) => {
                                if peer_id == local_peer_id
                                    || bootstrap_peer_ids.contains(&peer_id)
                                {
                                    continue;
                                }
                                watch_contact_peer(
                                    &mut reconnect_targets,
                                    peer_id,
                                    &bootstrap_peer_ids,
                                    local_peer_id,
                                );
                                if !peer_prekeys.contains_key(&peer_id) {
                                    let qid = swarm
                                        .behaviour_mut()
                                        .kad
                                        .get_record(prekey_record_key(peer_id));
                                    pending_kad_mail.insert(
                                        qid,
                                        MailboxKadOp::CachePrekey {
                                            peer: peer_id,
                                            prekey_bytes: None,
                                        },
                                    );
                                }
                                if !swarm.is_connected(&peer_id) {
                                    // Circuit-first; LAN separately. Не кормим dial
                                    // ephemeral NAT из Listener — они блокируют набор.
                                    dial_peer_live_circuits(
                                        &mut swarm,
                                        peer_id,
                                        &void_bootstraps,
                                        false,
                                    );
                                    let lan: Vec<Multiaddr> = peer_addrs
                                        .get(&peer_id)
                                        .into_iter()
                                        .flatten()
                                        .chain(
                                            reconnect_targets
                                                .get(&peer_id)
                                                .into_iter()
                                                .flatten(),
                                        )
                                        .filter(|a| is_likely_lan_addr(a) && !is_junk_addr(a))
                                        .cloned()
                                        .collect();
                                    if !lan.is_empty() {
                                        dial_peer_best_effort(
                                            &mut swarm,
                                            peer_id,
                                            lan,
                                            &void_bootstraps,
                                        );
                                    }
                                    // Hello after ConnectionEstablished — not now.
                                    continue;
                                }
                                let now_hs =
                                    chrono::Local::now().format("%H:%M:%S").to_string();
                                // Do not force — ConnectionEstablished may already have
                                // a valid pending Hello; clobbering it breaks E2EE.
                                let _ = ensure_e2ee_handshake_started(
                                    &mut swarm,
                                    &local_key,
                                    local_peer_id,
                                    my_public_key,
                                    peer_id,
                                    &sessions,
                                    &mut pending_handshakes,
                                    &mut handshake_started,
                                    &now_hs,
                                    false,
                                )
                                .await;
                            }
                            UICommand::DialPeer(peer_id, addrs) => {
                                 if bootstrap_peer_ids.contains(&peer_id) {
                                     dial_bootstrap_direct(&mut swarm, peer_id, addrs);
                                     continue;
                                 }
                                 let short = &peer_id.to_string()[..16];
                                 watch_contact_peer(
                                     &mut reconnect_targets,
                                     peer_id,
                                     &bootstrap_peer_ids,
                                     local_peer_id,
                                 );
                                 // Только LAN/circuit в книгу реконнекта — без public NAT.
                                 let safe: Vec<Multiaddr> = addrs
                                     .into_iter()
                                     .map(|a| normalize_peer_addr(a, peer_id))
                                     .filter(|a| is_usable_contact_redial_addr(a))
                                     .collect();
                                 {
                                     let list = reconnect_targets.entry(peer_id).or_default();
                                     list.retain(is_usable_contact_redial_addr);
                                     for addr in &safe {
                                         if !list.contains(addr) {
                                             list.push(addr.clone());
                                         }
                                         swarm.behaviour_mut().kad.add_address(&peer_id, addr.clone());
                                     }
                                     // Не копим десятки протухших LAN-адресов: держим последние 4.
                                     const MAX_CONTACT_ADDRS: usize = 4;
                                     if list.len() > MAX_CONTACT_ADDRS {
                                         let drain = list.len() - MAX_CONTACT_ADDRS;
                                         list.drain(0..drain);
                                     }
                                 }
                                 if swarm.is_connected(&peer_id) {
                                     continue;
                                 }
                                 if contact_dial_at
                                     .get(&peer_id)
                                     .is_some_and(|t| t.elapsed() < Duration::from_secs(4))
                                 {
                                     continue;
                                 }
                                 contact_dial_at.insert(peer_id, Instant::now());
                                 let lan: Vec<Multiaddr> = safe
                                     .iter()
                                     .filter(|a| !is_circuit_addr(a))
                                     .rev()
                                     .take(4)
                                     .cloned()
                                     .collect();
                                 debug!(
                                     "🔌 UI_COMMAND: DialPeer {} (lan={}, circuit-first)",
                                     short,
                                     lan.len()
                                 );
                                 dial_peer_live_circuits(
                                     &mut swarm,
                                     peer_id,
                                     &void_bootstraps,
                                     false,
                                 );
                                 if !lan.is_empty() {
                                     dial_peer_best_effort(
                                         &mut swarm,
                                         peer_id,
                                         lan,
                                         &void_bootstraps,
                                     );
                                 } else if !bootstrap_peer_ids
                                     .iter()
                                     .any(|b| swarm.is_connected(b))
                                 {
                                     let _ = event_tx
                                         .send(NetworkEvent::Status(format!(
                                             "🔍 У {} нет LAN/relay — ищу через DHT…",
                                             short
                                         )))
                                         .await;
                                     swarm.behaviour_mut().kad.get_closest_peers(peer_id);
                                 }
                             }
                            UICommand::JoinViaNode(input) => {
                                let parsed = parse_seed_dial_addrs(&input);
                                match parsed {
                                    Some((addrs, peer_id_opt)) => {
                                        if let Some(pid) = peer_id_opt {
                                            pending_seed_peers.insert(pid);
                                        } else {
                                            pending_seed_bare = true;
                                        }
                                        let pid = peer_id_opt
                                            .unwrap_or(*swarm.local_peer_id());
                                        dial_bootstrap_direct(&mut swarm, pid, addrs);
                                        let _ = event_tx
                                            .send(NetworkEvent::Status(
                                                "📞 Вход в сеть: один TCP без проверки /p2p/…".into(),
                                            ))
                                            .await;
                                    }
                                    None => {
                                        let _ = event_tx
                                            .send(NetworkEvent::Status(format!(
                                                "⚠ Не понял адрес: {}. Нужен IP, IP:PORT или /ip4/…/udp/…/quic-v1[/p2p/…]",
                                                input
                                            )))
                                            .await;
                                    }
                                }
                            }
                            UICommand::ReloadBootstraps(vault_bootstraps) => {
                                let merged = void_bootstrap_multiaddrs(&vault_bootstraps);
                                if merged.is_empty() {
                                    let _ = event_tx
                                        .send(NetworkEvent::Status(
                                            "Нет bootstrap: добавьте ноду в vault (вход в сеть) или задайте VOID_BOOTSTRAP."
                                                .into(),
                                        ))
                                        .await;
                                } else {
                                    let added = merge_bootstraps_into_swarm(
                                        &mut swarm,
                                        &mut void_bootstraps,
                                        &mut bootstrap_peer_ids,
                                        &merged,
                                        true,
                                    );
                                    configured_bootstrap_ids =
                                        bootstrap_peer_ids_from(&void_bootstraps);
                                    onion_rt_set_hop_addrs(bootstrap_addrs_by_peer(&void_bootstraps));
                                    let _ = event_tx
                                        .send(NetworkEvent::Status(format!(
                                            "🌐 VOID: {} bootstrap-узл(ов) из vault ({} новых).",
                                            merged.len(),
                                            added
                                        )))
                                        .await;
                                }
                            }
                            UICommand::SetOnionTrace(on) => {
                                onion_rt_set_trace(on);
                            }
                            UICommand::SnapshotDhtRoutingPeers => {
                                let ids = kad_routing_peer_ids(&mut swarm.behaviour_mut().kad);
                                let total = ids.len();
                                let lines: Vec<String> = ids
                                    .iter()
                                    .take(256)
                                    .map(|p| p.to_string())
                                    .collect();
                                let _ = event_tx
                                    .send(NetworkEvent::DhtRoutingPeers { total, lines })
                                    .await;
                            }
                            UICommand::SendMessage {
                                sender_name,
                                text,
                                recipient,
                                message_id,
                                is_retry,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                debug!(
                                    target: "void_net",
                                    time = %now,
                                    text_len = text.len(),
                                    has_recipient = recipient.is_some(),
                                    is_retry,
                                    "UI_SEND"
                                );
                                let msg_id = message_id.unwrap_or_else(new_message_id);
                                let msg = ChatMessage {
                                    id: msg_id,
                                    sender_id: local_peer_id.to_string(),
                                    sender_name: sender_name.clone(),
                                    recipient_id: recipient.map(|p| p.to_string()),
                                    text: text.clone(),
                                    timestamp: chrono::Local::now().format("%H:%M").to_string(),
                                    delivery: OutgoingDeliveryStatus::Pending,
                                    voice: None,
                                    file: None,
                                    group_id: None,
                                };

                                let json_data = match serde_json::to_vec(&msg) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        debug!(
                                            "[{}] ❌ UI_SEND: serde_json сообщения: {}",
                                            now, e
                                        );
                                        let _ = event_tx
                                            .send(NetworkEvent::Status(format!(
                                                "❌ Не удалось сериализовать сообщение: {}",
                                                e
                                            )))
                                            .await;
                                        if !is_retry {
                                            let _ = event_tx.send(NetworkEvent::ChatMessage(msg)).await;
                                        }
                                        continue;
                                    }
                                };

                                if let Some(peer_id) = recipient {
                                    // Same-NAT / no direct path: kick DHT + dial
                                    // (incl. bootstrap circuit) before handshake/send.
                                    let connected = swarm.is_connected(&peer_id);
                                    if !connected {
                                        let key = peer_dht_record_key(peer_id);
                                        swarm.behaviour_mut().kad.get_providers(key);
                                        swarm.behaviour_mut().kad.get_closest_peers(peer_id);
                                        if !peer_prekeys.contains_key(&peer_id) {
                                            let qid = swarm
                                                .behaviour_mut()
                                                .kad
                                                .get_record(prekey_record_key(peer_id));
                                            pending_kad_mail.insert(
                                                qid,
                                                MailboxKadOp::CachePrekey {
                                                    peer: peer_id,
                                                    prekey_bytes: None,
                                                },
                                            );
                                        }
                                        dial_peer_live_circuits(
                                            &mut swarm,
                                            peer_id,
                                            &void_bootstraps,
                                            false,
                                        );
                                        let lan: Vec<Multiaddr> = peer_addrs
                                            .get(&peer_id)
                                            .into_iter()
                                            .flatten()
                                            .chain(
                                                reconnect_targets
                                                    .get(&peer_id)
                                                    .into_iter()
                                                    .flatten(),
                                            )
                                            .chain(
                                                contact_seed_addrs
                                                    .iter()
                                                    .filter(|(p, _)| *p == peer_id)
                                                    .map(|(_, a)| a),
                                            )
                                            .filter(|a| is_likely_lan_addr(a) && !is_junk_addr(a))
                                            .cloned()
                                            .collect();
                                        if !lan.is_empty() {
                                            dial_peer_best_effort(
                                                &mut swarm,
                                                peer_id,
                                                lan,
                                                &void_bootstraps,
                                            );
                                        }
                                        debug!(
                                            "[{}] 📡 UI_SEND: circuit/LAN dial к {} (нет живой сессии)",
                                            now,
                                            &peer_id.to_string()[..8]
                                        );
                                    }
                                    let mut force_dead_session_reset = false;
                                    if is_retry && sessions.contains_key(&peer_id) {
                                        let session_age = session_established_at
                                            .get(&peer_id)
                                            .map(|t| t.elapsed())
                                            .unwrap_or_default();
                                        let last_dec_age = last_peer_decrypted_at
                                            .get(&peer_id)
                                            .map(|t| t.elapsed());
                                        let since_reset = last_dead_session_reset_at
                                            .get(&peer_id)
                                            .map(|t| t.elapsed());
                                        let retries = session_unacked_retries
                                            .entry(peer_id)
                                            .and_modify(|n| *n = n.saturating_add(1))
                                            .or_insert(1);
                                        let has_path = connected
                                            || onion_rt_hops_for(
                                                peer_id,
                                                swarm.connected_peers().copied(),
                                            )
                                            .is_some();
                                        if has_path
                                            && should_reset_stale_e2ee_session(
                                                session_age,
                                                last_dec_age,
                                                *retries,
                                                since_reset,
                                            )
                                        {
                                            warn!(
                                                "[{}] 🔄 E2EE: нет подтверждений от {} ({} повтор.) — сброс зависшей сессии и новый Hello",
                                                now,
                                                &peer_id.to_string()[..8],
                                                *retries
                                            );
                                            force_dead_session_reset = true;
                                            last_dead_session_reset_at
                                                .insert(peer_id, Instant::now());
                                            session_unacked_retries.remove(&peer_id);
                                            drop_e2ee_session(
                                                &mut sessions,
                                                &mut session_established_at,
                                                peer_id,
                                            );
                                            pending_handshakes.remove(&peer_id);
                                            handshake_started.remove(&peer_id);
                                        }
                                    }
                                    if sessions.contains_key(&peer_id) {
                                        let msg_id_for_send =
                                            chat_message_id_from_json(json_data.as_slice());
                                        // Retry: снимаем залипший in-flight (таймаут ещё не пришёл).
                                        if is_retry {
                                            if let Some(ref mid) = msg_id_for_send {
                                                outbound_msg_requests.retain(|_, (p, id, _)| {
                                                    !(*p == peer_id && id == mid)
                                                });
                                            }
                                        }
                                        let in_flight = msg_id_for_send.as_ref().is_some_and(|mid| {
                                            outbound_msg_requests
                                                .values()
                                                .any(|(p, id, _)| *p == peer_id && id == mid)
                                        });
                                        if in_flight {
                                            debug!(
                                                "[{}] ⏭ E2EE: {} уже в полёте к {}",
                                                now,
                                                msg_id_for_send
                                                    .as_deref()
                                                    .map(|s| &s[..8.min(s.len())])
                                                    .unwrap_or("?"),
                                                &peer_id.to_string()[..8]
                                            );
                                        } else {
                                            let _ = send_encrypted_chat_payload(
                                                &mut swarm,
                                                &mut sessions,
                                                &mut outbound_msg_requests,
                                                &mut outbound_delete_requests,
                                                &event_tx,
                                                peer_id,
                                                json_data,
                                                None,
                                                &now,
                                            )
                                            .await;
                                        }
                                        // Заодно сливаем всё, что застряло в буфере «до сессии».
                                        flush_pending_encrypted_messages(
                                            &mut swarm,
                                            &mut sessions,
                                            &mut outbound_msg_requests,
                                            &mut outbound_delete_requests,
                                            &event_tx,
                                            peer_id,
                                            &mut pending_messages,
                                            &now,
                                        )
                                        .await;
                                    } else {
                                        // Never Hello until connected — bare send_request
                                        // dials without circuit addrs and fails → stuck ○.
                                        // Never force Hello on normal send — that clobbers
                                        // an in-flight ephem secret and breaks the ratchet.
                                        // Exception: dead-session reset over live TCP or onion.
                                        let can_hello = connected
                                            || (force_dead_session_reset
                                                && onion_rt_hops_for(
                                                    peer_id,
                                                    swarm.connected_peers().copied(),
                                                )
                                                .is_some());
                                        if can_hello {
                                            let _ = ensure_e2ee_handshake_started(
                                                &mut swarm,
                                                &local_key,
                                                local_peer_id,
                                                my_public_key,
                                                peer_id,
                                                &sessions,
                                                &mut pending_handshakes,
                                                &mut handshake_started,
                                                &now,
                                                force_dead_session_reset,
                                            )
                                            .await;
                                        }
                                        let msg_id_for_dedup =
                                            chat_message_id_from_json(json_data.as_slice());
                                        let queue = pending_messages.entry(peer_id).or_default();
                                        if let Some(ref mid) = msg_id_for_dedup {
                                            if queue.iter().any(|b| {
                                                chat_message_id_from_json(b.as_slice()).as_deref()
                                                    == Some(mid.as_str())
                                            }) {
                                                debug!(
                                                    "[{}] ⏭ E2EE: сообщение {} уже в буфере для {}",
                                                    now,
                                                    &mid[..8.min(mid.len())],
                                                    &peer_id.to_string()[..8]
                                                );
                                            } else {
                                                queue.push(json_data);
                                            }
                                        } else {
                                            queue.push(json_data);
                                        }
                                        let _ = event_tx
                                            .send(NetworkEvent::MessageAwaitingSession(peer_id))
                                            .await;
                                        // Offline nudge only when we are NOT live-connected.
                                        if !connected {
                                            let _ = event_tx
                                                .send(NetworkEvent::SendFailedDial(peer_id))
                                                .await;
                                        }
                                        debug!(
                                            "[{}] ⏳ E2EE: Сообщение буферизовано до хендшейка с {}",
                                            now,
                                            &peer_id.to_string()[..8]
                                        );
                                    }
                                } else {
                                    debug!(
                                        "[{}] ⚠️ Попытка отправить сообщение без получателя (Global Chat отключен)",
                                        now
                                    );
                                }
                                if !is_retry {
                                    let _ = event_tx.send(NetworkEvent::ChatMessage(msg)).await;
                                }
                            }
                            UICommand::SendGroupMessage {
                                sender_name,
                                text,
                                group_id,
                                members,
                                message_id,
                                is_retry,
                                voice_path,
                                voice_duration_secs,
                                voice_transfer_id,
                                voice_only_members,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                let msg_id = message_id.unwrap_or_else(new_message_id);
                                let me = local_peer_id.to_string();
                                let has_voice = voice_path
                                    .as_ref()
                                    .is_some_and(|p| !p.is_empty())
                                    && voice_transfer_id.is_some();
                                let base_tid = voice_transfer_id.unwrap_or([0u8; 16]);
                                let voice_path = voice_path.unwrap_or_default();
                                let msg = ChatMessage {
                                    id: msg_id.clone(),
                                    sender_id: me.clone(),
                                    sender_name: sender_name.clone(),
                                    recipient_id: None,
                                    text: if has_voice {
                                        String::new()
                                    } else {
                                        text.clone()
                                    },
                                    timestamp: chrono::Local::now().format("%H:%M").to_string(),
                                    delivery: OutgoingDeliveryStatus::Pending,
                                    voice: if has_voice {
                                        Some(VoiceMeta {
                                            transfer_id: transfer_id_to_hex(&base_tid),
                                            duration_secs: voice_duration_secs,
                                        })
                                    } else {
                                        None
                                    },
                                    file: None,
                                    group_id: Some(group_id.clone()),
                                };
                                for peer_id in members {
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    let send_chat = !voice_only_members.contains(&peer_id);
                                    let peer_tid = if has_voice {
                                        per_peer_voice_transfer_id(&base_tid, peer_id)
                                    } else {
                                        base_tid
                                    };
                                    let mut per_peer_msg = msg.clone();
                                    if has_voice {
                                        per_peer_msg.voice = Some(VoiceMeta {
                                            transfer_id: transfer_id_to_hex(&peer_tid),
                                            duration_secs: voice_duration_secs,
                                        });
                                    }
                                    let per_json = match serde_json::to_vec(&per_peer_msg) {
                                        Ok(v) => v,
                                        Err(_) => continue,
                                    };
                                    if sessions.contains_key(&peer_id) {
                                        if send_chat {
                                            let msg_id_for_send =
                                                chat_message_id_from_json(per_json.as_slice());
                                            let in_flight = msg_id_for_send.as_ref().is_some_and(|mid| {
                                                outbound_msg_requests.values().any(|(p, id, _)| {
                                                    *p == peer_id && id == mid
                                                })
                                            });
                                            if !in_flight {
                                                let _ = send_encrypted_chat_payload(
                                                    &mut swarm,
                                                    &mut sessions,
                                                    &mut outbound_msg_requests,
                                                    &mut outbound_delete_requests,
                                                    &event_tx,
                                                    peer_id,
                                                    per_json,
                                                    None,
                                                    &now,
                                                )
                                                .await;
                                            }
                                        }
                                        if has_voice {
                                            start_voice_file_transfer(
                                                &mut swarm,
                                                &mut sessions,
                                                &mut outgoing_transfers,
                                                &relay_peers,
                                                &event_tx,
                                                peer_id,
                                                &voice_path,
                                                peer_tid,
                                            )
                                            .await;
                                        }
                                    } else {
                                        kick_group_peer_path(
                                            &mut swarm,
                                            &local_key,
                                            local_peer_id,
                                            my_public_key,
                                            peer_id,
                                            &sessions,
                                            &mut pending_handshakes,
                                            &mut handshake_started,
                                            &mut reconnect_targets,
                                            &bootstrap_peer_ids,
                                            &void_bootstraps,
                                            &now,
                                        )
                                        .await;
                                        if send_chat {
                                            let queue =
                                                pending_messages.entry(peer_id).or_default();
                                            if let Some(ref mid) =
                                                chat_message_id_from_json(per_json.as_slice())
                                            {
                                                if !queue.iter().any(|b| {
                                                    chat_message_id_from_json(b.as_slice())
                                                        .as_deref()
                                                        == Some(mid.as_str())
                                                }) {
                                                    queue.push(per_json);
                                                }
                                            } else {
                                                queue.push(per_json);
                                            }
                                        }
                                        if has_voice {
                                            let vq =
                                                pending_voice_transfers.entry(peer_id).or_default();
                                            if !vq.iter().any(|v| v.transfer_id == peer_tid) {
                                                vq.push(PendingVoiceTransfer {
                                                    path: voice_path.clone(),
                                                    transfer_id: peer_tid,
                                                });
                                            }
                                            let _ = event_tx
                                                .send(NetworkEvent::VoiceSendDeferred {
                                                    recipient: peer_id,
                                                    path: voice_path.clone(),
                                                    duration_secs: voice_duration_secs,
                                                    message_id: msg_id.clone(),
                                                    transfer_id: peer_tid,
                                                })
                                                .await;
                                        }
                                        let _ = event_tx
                                            .send(NetworkEvent::MessageAwaitingSession(peer_id))
                                            .await;
                                    }
                                }
                                // Атомарность: голосовое групповое не показываем здесь — только
                                // когда voice_ack(ok=true) придёт от ВСЕХ участников (apply_voice_ack).
                                // Текстовые групповые сообщения показываем как раньше — сразу.
                                if !is_retry && !has_voice {
                                    let _ = event_tx.send(NetworkEvent::ChatMessage(msg)).await;
                                } else {
                                    let _ = msg;
                                }
                            }
                            UICommand::SendGroupMls {
                                group_id,
                                epoch,
                                body,
                                recipients,
                                message_id,
                            } => {
                                if !crate::group::validate_group_id(&group_id)
                                    || body.is_empty()
                                    || body.len() > 256 * 1024
                                {
                                    continue;
                                }
                                for peer_id in recipients {
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    let packet = V1Packet::GroupMls {
                                        group_id: group_id.clone(),
                                        epoch,
                                        body: body.clone(),
                                    };
                                    let rid = rr_send(&mut swarm, &peer_id, packet);
                                    if !message_id.is_empty() {
                                        outbound_group_mls.insert(rid, (peer_id, message_id.clone()));
                                    }
                                }
                            }
                            UICommand::SendMlsKeyPackage {
                                recipient,
                                group_id,
                                body,
                            } => {
                                if recipient == local_peer_id
                                    || !crate::group::validate_group_id(&group_id)
                                    || body.is_empty()
                                    || body.len() > 64 * 1024
                                {
                                    continue;
                                }
                                rr_send(
                                    &mut swarm,
                                    &recipient,
                                    V1Packet::MlsKeyPackage { group_id, body },
                                );
                            }
                            UICommand::SendGroupSync {
                                group_id,
                                group_name,
                                creator_id,
                                members,
                                recipients,
                                version,
                                mls,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                let Some(json_data) = build_group_sync_json(
                                    Some(&local_key),
                                    &group_id,
                                    &group_name,
                                    &creator_id,
                                    version,
                                    &members,
                                    mls,
                                ) else {
                                    continue;
                                };
                                for peer_id in recipients {
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    if sessions.contains_key(&peer_id) {
                                        let _ = send_encrypted_chat_payload(
                                            &mut swarm,
                                            &mut sessions,
                                            &mut outbound_msg_requests,
                                            &mut outbound_delete_requests,
                                            &event_tx,
                                            peer_id,
                                            json_data.clone(),
                                            None,
                                            &now,
                                        )
                                        .await;
                                    } else {
                                        if swarm.is_connected(&peer_id) {
                                            let _ = ensure_e2ee_handshake_started(
                                                &mut swarm,
                                                &local_key,
                                                local_peer_id,
                                                my_public_key,
                                                peer_id,
                                                &sessions,
                                                &mut pending_handshakes,
                                                &mut handshake_started,
                                                &now,
                                                false,
                                            )
                                            .await;
                                        } else {
                                            watch_contact_peer(
                                                &mut reconnect_targets,
                                                peer_id,
                                                &bootstrap_peer_ids,
                                                local_peer_id,
                                            );
                                            dial_peer_live_circuits(
                                                &mut swarm,
                                                peer_id,
                                                &void_bootstraps,
                                                false,
                                            );
                                        }
                                        pending_messages
                                            .entry(peer_id)
                                            .or_default()
                                            .push(json_data.clone());
                                    }
                                }
                            }
                            UICommand::SendGroupLeave {
                                group_id,
                                peer_id,
                                recipients,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                let Some(json_data) =
                                    build_group_leave_json(&group_id, &peer_id)
                                else {
                                    continue;
                                };
                                for peer_id in recipients {
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    if sessions.contains_key(&peer_id) {
                                        let _ = send_encrypted_chat_payload(
                                            &mut swarm,
                                            &mut sessions,
                                            &mut outbound_msg_requests,
                                            &mut outbound_delete_requests,
                                            &event_tx,
                                            peer_id,
                                            json_data.clone(),
                                            None,
                                            &now,
                                        )
                                        .await;
                                    } else {
                                        pending_messages
                                            .entry(peer_id)
                                            .or_default()
                                            .push(json_data.clone());
                                    }
                                }
                            }
                            UICommand::SendGroupDelete {
                                group_id,
                                recipients,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                let Some(json_data) = build_group_delete_json(&group_id) else {
                                    continue;
                                };
                                for peer_id in recipients {
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    if sessions.contains_key(&peer_id) {
                                        let _ = send_encrypted_chat_payload(
                                            &mut swarm,
                                            &mut sessions,
                                            &mut outbound_msg_requests,
                                            &mut outbound_delete_requests,
                                            &event_tx,
                                            peer_id,
                                            json_data.clone(),
                                            None,
                                            &now,
                                        )
                                        .await;
                                    } else {
                                        pending_messages
                                            .entry(peer_id)
                                            .or_default()
                                            .push(json_data.clone());
                                    }
                                }
                            }
                            UICommand::SendReadReceipt { peer, message_ids } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                if message_ids.is_empty() {
                                    continue;
                                }
                                let Some(json_data) =
                                    crate::protocol::build_read_receipt_json(&message_ids)
                                else {
                                    continue;
                                };
                                if sessions.contains_key(&peer) {
                                    let _ = send_encrypted_chat_payload(
                                        &mut swarm,
                                        &mut sessions,
                                        &mut outbound_msg_requests,
                                        &mut outbound_delete_requests,
                                        &event_tx,
                                        peer,
                                        json_data,
                                        Some(&message_ids),
                                        &now,
                                    )
                                    .await;
                                } else {
                                    let queue = pending_read_receipts.entry(peer).or_default();
                                    if !queue.iter().any(|batch| batch == &message_ids) {
                                        queue.push(message_ids);
                                    }
                                }
                            }
                            // ─── Файловый sub-протокол ──────────────────────
                            UICommand::SendFile {
                                recipient,
                                path,
                                kind,
                                message_id,
                                transfer_id,
                                sender_name,
                                filename,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                let filename = file_transfer::offer_filename(&path, &filename);
                                let file_kind = if kind == file_transfer::FileKind::Other {
                                    file_transfer::FileKind::from_filename(&filename)
                                } else {
                                    kind
                                };
                                let tid = transfer_id.unwrap_or_else(|| {
                                    let mut t = [0u8; 16];
                                    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut t);
                                    t
                                });
                                let size = file_transfer::advertised_plain_size(
                                    std::path::Path::new(&path),
                                );
                                if let Some(mid) = message_id.clone() {
                                        let msg = ChatMessage {
                                            id: mid,
                                            sender_id: local_peer_id.to_string(),
                                            sender_name: sender_name.clone(),
                                            recipient_id: Some(recipient.to_string()),
                                            text: String::new(),
                                            timestamp: chrono::Local::now().format("%H:%M").to_string(),
                                            delivery: OutgoingDeliveryStatus::Pending,
                                            voice: None,
                                            file: Some(FileMeta {
                                                transfer_id: transfer_id_to_hex(&tid),
                                                filename: filename.clone(),
                                                size,
                                                local_path: None,
                                                sha256: String::new(),
                                            }),
                                            group_id: None,
                                        };
                                        if let Ok(json_data) = serde_json::to_vec(&msg) {
                                            if sessions.contains_key(&recipient) {
                                                let _ = send_encrypted_chat_payload(
                                                    &mut swarm,
                                                    &mut sessions,
                                                    &mut outbound_msg_requests,
                                                    &mut outbound_delete_requests,
                                                    &event_tx,
                                                    recipient,
                                                    json_data,
                                                    None,
                                                    &now,
                                                )
                                                .await;
                                            } else {
                                                requeue_pending_chat_json(
                                                    &mut pending_messages,
                                                    recipient,
                                                    json_data,
                                                );
                                        }
                                    }
                                }
                                if !sessions.contains_key(&recipient) {
                                    let q = pending_named_files.entry(recipient).or_default();
                                    if !q.iter().any(|f| f.transfer_id == tid) {
                                        q.push(PendingNamedFileTransfer {
                                            path: path.clone(),
                                            transfer_id: tid,
                                            filename: filename.clone(),
                                            kind: file_kind,
                                        });
                                    }
                                    let _ = event_tx
                                        .send(NetworkEvent::FileSendDeferred {
                                            recipient,
                                            path,
                                            kind: file_kind,
                                        })
                                        .await;
                                    continue;
                                }
                                start_named_file_transfer(
                                    &mut swarm,
                                    &mut sessions,
                                    &mut outgoing_transfers,
                                    &relay_peers,
                                    &event_tx,
                                    recipient,
                                    &path,
                                    tid,
                                    filename,
                                    file_kind,
                                    &file_cache_key,
                                )
                                .await;
                            }
                            UICommand::SendGroupFile {
                                sender_name,
                                group_id,
                                members,
                                path,
                                message_id,
                                transfer_id,
                                is_retry,
                                filename,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                let filename = file_transfer::offer_filename(&path, &filename);
                                let file_kind = file_transfer::FileKind::from_filename(&filename);
                                let size = file_transfer::advertised_plain_size(
                                    std::path::Path::new(&path),
                                );
                                let msg = ChatMessage {
                                    id: message_id.clone(),
                                    sender_id: local_peer_id.to_string(),
                                    sender_name: sender_name.clone(),
                                    recipient_id: None,
                                    text: String::new(),
                                    timestamp: chrono::Local::now().format("%H:%M").to_string(),
                                    delivery: OutgoingDeliveryStatus::Pending,
                                    voice: None,
                                    file: Some(FileMeta {
                                        transfer_id: transfer_id_to_hex(&transfer_id),
                                        filename: filename.clone(),
                                        size,
                                        local_path: None,
                                        sha256: String::new(),
                                    }),
                                    group_id: Some(group_id.clone()),
                                };
                                for peer_id in members {
                                    if peer_id == local_peer_id {
                                        continue;
                                    }
                                    let peer_tid =
                                        per_peer_voice_transfer_id(&transfer_id, peer_id);
                                    let mut per_peer_msg = msg.clone();
                                    if let Some(ref mut f) = per_peer_msg.file {
                                        f.transfer_id = transfer_id_to_hex(&peer_tid);
                                    }
                                    let per_json = match serde_json::to_vec(&per_peer_msg) {
                                        Ok(v) => v,
                                        Err(_) => continue,
                                    };
                                    if sessions.contains_key(&peer_id) {
                                        let _ = send_encrypted_chat_payload(
                                            &mut swarm,
                                            &mut sessions,
                                            &mut outbound_msg_requests,
                                            &mut outbound_delete_requests,
                                            &event_tx,
                                            peer_id,
                                            per_json,
                                            None,
                                            &now,
                                        )
                                        .await;
                                        start_named_file_transfer(
                                            &mut swarm,
                                            &mut sessions,
                                            &mut outgoing_transfers,
                                            &relay_peers,
                                            &event_tx,
                                            peer_id,
                                            &path,
                                            peer_tid,
                                            filename.clone(),
                                            file_kind,
                                            &file_cache_key,
                                        )
                                        .await;
                                    } else {
                                        kick_group_peer_path(
                                            &mut swarm,
                                            &local_key,
                                            local_peer_id,
                                            my_public_key,
                                            peer_id,
                                            &sessions,
                                            &mut pending_handshakes,
                                            &mut handshake_started,
                                            &mut reconnect_targets,
                                            &bootstrap_peer_ids,
                                            &void_bootstraps,
                                            &now,
                                        )
                                        .await;
                                        requeue_pending_chat_json(
                                            &mut pending_messages,
                                            peer_id,
                                            per_json,
                                        );
                                        let q = pending_named_files.entry(peer_id).or_default();
                                        if !q.iter().any(|f| f.transfer_id == peer_tid) {
                                            q.push(PendingNamedFileTransfer {
                                                path: path.clone(),
                                                transfer_id: peer_tid,
                                                filename: filename.clone(),
                                                kind: file_kind,
                                            });
                                        }
                                        let _ = event_tx
                                            .send(NetworkEvent::FileSendDeferred {
                                                recipient: peer_id,
                                                path: path.clone(),
                                                kind: file_kind,
                                            })
                                            .await;
                                    }
                                }
                                if !is_retry {
                                    let _ = event_tx.send(NetworkEvent::ChatMessage(msg)).await;
                                }
                            }
                            UICommand::SendVoiceMessage {
                                sender_name,
                                recipient,
                                path,
                                duration_secs,
                                message_id,
                                transfer_id,
                                is_retry,
                            } => {
                                let now = chrono::Local::now().format("%H:%M:%S").to_string();
                                let msg = ChatMessage {
                                    id: message_id.clone(),
                                    sender_id: local_peer_id.to_string(),
                                    sender_name: sender_name.clone(),
                                    recipient_id: Some(recipient.to_string()),
                                    text: String::new(),
                                    timestamp: chrono::Local::now().format("%H:%M").to_string(),
                                    delivery: OutgoingDeliveryStatus::Pending,
                                    voice: Some(VoiceMeta {
                                        transfer_id: transfer_id_to_hex(&transfer_id),
                                        duration_secs,
                                    }),
                                    file: None,
                                    group_id: None,
                                };

                                let json_data = match serde_json::to_vec(&msg) {
                                    Ok(v) => v,
                                    Err(e) => {
                                        let _ = event_tx
                                            .send(NetworkEvent::Status(format!(
                                                "❌ Не удалось сериализовать голосовое: {}",
                                                e
                                            )))
                                            .await;
                                        continue;
                                    }
                                };

                                if !sessions.contains_key(&recipient) {
                                    if swarm.is_connected(&recipient) {
                                        let _ = ensure_e2ee_handshake_started(
                                            &mut swarm,
                                            &local_key,
                                            local_peer_id,
                                            my_public_key,
                                            recipient,
                                            &sessions,
                                            &mut pending_handshakes,
                                            &mut handshake_started,
                                            &now,
                                            false,
                                        )
                                        .await;
                                    }
                                    let msg_id_for_dedup =
                                        chat_message_id_from_json(json_data.as_slice());
                                    let queue = pending_messages.entry(recipient).or_default();
                                    if let Some(ref mid) = msg_id_for_dedup {
                                        if !queue.iter().any(|b| {
                                            chat_message_id_from_json(b.as_slice()).as_deref()
                                                == Some(mid.as_str())
                                        }) {
                                            queue.push(json_data);
                                        }
                                    } else {
                                        queue.push(json_data);
                                    }
                                    let vq = pending_voice_transfers.entry(recipient).or_default();
                                    if !vq
                                        .iter()
                                        .any(|v| v.transfer_id == transfer_id)
                                    {
                                        vq.push(PendingVoiceTransfer {
                                            path: path.clone(),
                                            transfer_id,
                                        });
                                    }
                                    let _ = event_tx
                                        .send(NetworkEvent::MessageAwaitingSession(recipient))
                                        .await;
                                    let _ = event_tx
                                        .send(NetworkEvent::VoiceSendDeferred {
                                            recipient,
                                            path,
                                            duration_secs,
                                            message_id: message_id.clone(),
                                            transfer_id,
                                        })
                                        .await;
                                    // Атомарность: голосовое не показываем в чате здесь — только
                                    // после voice_ack(ok=true) от получателя (см. apply_voice_ack).
                                    let _ = msg;
                                    debug!(
                                        "[{}] ⏳ E2EE: голосовое {} буферизовано до хендшейка с {}",
                                        now,
                                        &message_id[..8.min(message_id.len())],
                                        &recipient.to_string()[..8]
                                    );
                                    continue;
                                }

                                let msg_id_for_send =
                                    chat_message_id_from_json(json_data.as_slice());
                                let in_flight = msg_id_for_send.as_ref().is_some_and(|mid| {
                                    outbound_msg_requests
                                        .values()
                                        .any(|(p, id, _)| *p == recipient && id == mid)
                                });
                                if !in_flight {
                                    let _ = send_encrypted_chat_payload(
                                        &mut swarm,
                                        &mut sessions,
                                        &mut outbound_msg_requests,
                                        &mut outbound_delete_requests,
                                        &event_tx,
                                        recipient,
                                        json_data,
                                        None,
                                        &now,
                                    )
                                    .await;
                                }
                                // Атомарность: голосовое не показываем в чате здесь — только
                                // после voice_ack(ok=true) от получателя (см. apply_voice_ack).
                                let _ = msg;
                                let _ = is_retry;

                                start_voice_file_transfer(
                                    &mut swarm,
                                    &mut sessions,
                                    &mut outgoing_transfers,
                                    &relay_peers,
                                    &event_tx,
                                    recipient,
                                    &path,
                                    transfer_id,
                                )
                                .await;
                            }
                            UICommand::AcceptFile { transfer_id, from, save_dir } => {
                                // Сохраняем выбранную директорию в состояние передачи.
                                if let Some(t) = incoming_transfers.get_mut(&transfer_id) {
                                    t.save_dir = save_dir.clone();
                                }
                                let packet = file_transfer::FilePacket::Accept { transfer_id };
                                let _ = send_e2ee_file_ctrl(
                                    &mut swarm,
                                    &mut sessions,
                                    from,
                                    &packet,
                                );
                                if swarm.is_connected(&from) {
                                swarm.behaviour_mut().file_rr.send_request(&from, packet);
                                }
                                debug!(
                                    "✅ FILE: Accept transfer {:x?} от {} → {}",
                                    &transfer_id[..4],
                                    &from.to_string()[..8],
                                    save_dir.as_deref().unwrap_or("Downloads/VOID Messenger")
                                );
                            }
                            UICommand::RejectFile { transfer_id, from, reason } => {
                                let packet = file_transfer::FilePacket::Reject {
                                    transfer_id,
                                    reason: file_transfer::clamp_utf8_by_bytes(
                                        &reason,
                                        file_transfer::MAX_REJECT_REASON_BYTES,
                                    ),
                                };
                                let _ = send_e2ee_file_ctrl(
                                    &mut swarm,
                                    &mut sessions,
                                    from,
                                    &packet,
                                );
                                if swarm.is_connected(&from) {
                                swarm.behaviour_mut().file_rr.send_request(&from, packet);
                                }
                                incoming_transfers.remove(&transfer_id);
                                debug!(
                                    "✖ FILE: Reject transfer {:x?} ({})",
                                    &transfer_id[..4],
                                    reason
                                );
                            }
                            UICommand::CachePeerPrekeys(keys) => {
                                for (peer, pk) in keys {
                                    peer_prekeys.insert(peer, pk);
                                }
                            }
                            UICommand::CacheContactQueues(rows) => {
                                for (peer, rec) in rows {
                                    if let Some(g) = rec.grant() {
                                        write_grants.insert(peer, g);
                                    }
                                    if let Some(q) = rec.owned() {
                                        owned_queues.insert(peer, q);
                                        queue_ready.insert(peer);
                                    }
                                    if let Some(q) = rec.previous() {
                                        prev_queues.insert(peer, q);
                                    }
                                }
                                // Re-register loaded queues on any already-connected bootstraps.
                                let connected_boots: Vec<PeerId> = swarm
                                    .connected_peers()
                                    .copied()
                                    .filter(|p| {
                                        bootstrap_peer_ids.contains(p) && *p != local_peer_id
                                    })
                                    .collect();
                                for boot in connected_boots {
                                    register_queues_on_bootstrap(
                                        &mut swarm,
                                        boot,
                                        &owned_queues,
                                        &prev_queues,
                                        &mut pending_queue_creates,
                                    );
                                }
                            }
                            UICommand::FetchOfflineMailbox => {
                                // Только query, без dial: иначе Unlock шлёт это до
                                // первого swarm.poll и дублирует стартовый TCP.
                                query_relay_mailbox(
                                    &mut swarm,
                                    &local_key,
                                    local_peer_id,
                                    &bootstrap_peer_ids,
                                    &mut last_mailbox_query_at,
                                    &mut pending_mailbox_challenges,
                                    &mut pending_direct_mailbox_queries,
                                );
                                query_contact_queues(
                                    &mut swarm,
                                    local_peer_id,
                                    &bootstrap_peer_ids,
                                    &owned_queues,
                                    &prev_queues,
                                    &mut pending_queue_challenges,
                                );
                            }
                            UICommand::PublishOfflineOutbox { items, ack } => {
                                let mut by_recipient: HashMap<PeerId, Vec<OfflineOutboxItem>> =
                                    HashMap::new();
                                for item in items {
                                    by_recipient
                                        .entry(item.recipient)
                                        .or_default()
                                        .push(item);
                                }
                                let work_count = by_recipient.len() as u32;
                                let shared_gate =
                                    ack.map(|tx| publish_result_token(tx, work_count.max(1)));
                                if by_recipient.is_empty() {
                                    signal_publish_done(&shared_gate, false);
                                }
                                for (recipient, batch) in by_recipient {
                                    // Track Store for exit-flush / handoff, not for UI ✓.
                                    let recip_done: PublishDone = shared_gate
                                        .as_ref()
                                        .map(|g| once_publish_gate(g.clone()))
                                        .unwrap_or_else(|| Arc::new(|_| {}) as PublishDone);
                                    let reachable_boots: Vec<PeerId> = bootstrap_peer_ids
                                        .iter()
                                        .copied()
                                        .filter(|p| {
                                            *p != local_peer_id
                                                && *p != recipient
                                                && ((swarm.is_connected(p)
                                                    && !onion_rt_is_relay_peer(*p))
                                                    || onion_rt_mailbox_hops(
                                                        *p,
                                                        swarm.connected_peers().copied(),
                                                    )
                                                    .is_some())
                                        })
                                        .collect();
<<<<<<< HEAD
                                    let mut batch: Vec<_> = batch
=======
<<<<<<< HEAD
                                    let need_store: Vec<_> = batch
=======
                                    let mut batch: Vec<_> = batch
>>>>>>> master
>>>>>>> onion_fix
                                        .into_iter()
                                        .filter(|item| {
                                            let Some(nodes) = stored_mail_ids
                                                .get(&(recipient, item.message_id.clone()))
                                            else {
                                                return true;
                                            };
                                            if reachable_boots.is_empty() {
                                                nodes.is_empty()
                                            } else {
                                                !reachable_boots.iter().all(|b| nodes.contains(b))
                                            }
                                        })
                                        .collect();
                                    if need_store.is_empty() {
                                        recip_done(true);
                                        continue;
                                    }
<<<<<<< HEAD
=======
<<<<<<< HEAD
                                    // Filter out items already in-flight or queued on EVERY
                                    // currently reachable bootstrap. Offline/unreachable bootstraps
                                    // in `pending_relay` must NEVER block publishing new messages
                                    // to live bootstraps!
                                    let batch: Vec<_> = need_store
                                        .into_iter()
                                        .filter(|item| {
                                            if reachable_boots.is_empty() {
                                                return true;
                                            }
                                            reachable_boots.iter().any(|b| {
                                                let stored = stored_mail_ids
                                                    .get(&(recipient, item.message_id.clone()))
                                                    .is_some_and(|nodes| nodes.contains(b));
                                                if stored {
                                                    return false;
                                                }
                                                let inflight_rr =
                                                    outbound_mailbox_stores.values().any(|e| {
                                                        e.dest == *b
                                                            && e.recipient == recipient
                                                            && resolve_outer_item_id(&e.outer_id)
                                                                == item.message_id
                                                    });
                                                let inflight_onion =
                                                    mailbox_onion_has_item_for_dest(
                                                        *b,
                                                        recipient,
                                                        &item.message_id,
                                                    );
                                                let queued_live = pending_relay.has_item_for_relay(
                                                    *b,
                                                    recipient,
                                                    &item.message_id,
                                                    resolve_outer_item_id,
                                                );
                                                !inflight_rr && !inflight_onion && !queued_live
                                            })
                                        })
                                        .collect();
                                    if batch.is_empty() {
                                        recip_done(false);
                                        continue;
                                    }
                                    // If a PrekeyGet is already in flight for this recipient, merge
                                    // any newly arrived items into it instead of dropping them.
                                    let mut merged_into_prekey = false;
                                    for (r, existing_items, _) in outbound_prekey_gets.values_mut() {
                                        if *r == recipient {
                                            merged_into_prekey = true;
                                            for item in &batch {
                                                if !existing_items
                                                    .iter()
                                                    .any(|e| e.message_id == item.message_id)
                                                {
                                                    existing_items.push(item.clone());
                                                }
                                            }
                                        }
                                    }
                                    if merged_into_prekey {
=======
>>>>>>> onion_fix
                                    prioritize_offline_outbox_items(&mut batch);
                                    let busy = outbound_prekey_gets
                                        .values()
                                        .any(|(r, _, _)| *r == recipient)
                                        || outbound_mailbox_stores
                                            .values()
                                            .any(|e| e.recipient == recipient)
                                        || pending_store_has_recipient(recipient);
                                    if busy {
>>>>>>> master
                                        recip_done(false);
                                        continue;
                                    }
                                    opk_sealed.remove(&recipient);
                                    // Новое письмо не запечатывается на X25519 из PeerId.
                                    // Нет sealable prekey — пачка остаётся в outbox.bin.
                                    let need_prekey = batch;
                                    if !need_prekey.is_empty() {
                                        let got_bs = request_prekey_from_bootstraps(
                                            &mut swarm,
                                            &bootstrap_peer_ids,
                                            &void_bootstraps,
                                            recipient,
                                            need_prekey.clone(),
                                            Some(recip_done.clone()),
                                            &mut outbound_prekey_gets,
                                        );
                                        if !got_bs {
                                            let _ = event_tx
                                                .send(NetworkEvent::Status(format!(
                                                    "⚠ Нет prekey {} — ждём DHT/контакт online",
                                                    &recipient.to_string()
                                                        [..8.min(recipient.to_string().len())]
                                                )))
                                                .await;
                                        }
                                        let shared = Arc::new(Mutex::new(OpkFetch {
                                            recipient,
                                            items: need_prekey,
                                            done: Some(recip_done),
                                            spk: None,
                                            opk: None,
                                            spk_done: false,
                                            opk_done: false,
                                            taken: false,
                                        }));
                                        let spk_q = swarm
                                            .behaviour_mut()
                                            .kad
                                            .get_record(prekey_record_key(recipient));
                                        let opk_q = swarm
                                            .behaviour_mut()
                                            .kad
                                            .get_record(opk_record_key(recipient));
                                        pending_kad_mail.insert(
                                            spk_q,
                                            MailboxKadOp::BundleHalf {
                                                shared: shared.clone(),
                                                is_opk: false,
                                            },
                                        );
                                        pending_kad_mail.insert(
                                            opk_q,
                                            MailboxKadOp::BundleHalf {
                                                shared,
                                                is_opk: true,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ = hop_tick.tick() => {
                    // Живой circuit в swarm — Hop уже есть, даже если
                    // ReservationReqAccepted не дошёл до match.
                    for (relay, addr) in circuit_listen_relays(&swarm) {
                        local_listen_addrs.insert(addr.clone());
                        if relay_circuit_reserved.insert(relay) {
                            relay_hop_pending.remove(&relay);
                            hop_listen_after.remove(&relay);
                            if let Some(base) = bootstrap_hop_addr.get(&relay) {
                                let kad_addr = normalize_peer_addr(base.clone(), relay);
                                swarm.behaviour_mut().kad.add_address(&relay, kad_addr);
                            }
                            info!("Hop OK из swarm.listen ({})", addr);
                            kad_bootstrap_after =
                                Some(Instant::now() + Duration::from_secs(30));
                            emit_hop_ready(&event_tx, relay, Some(addr));
                        }
                    }
                    promote_pending_hop_if_due(
                        &mut swarm,
                        &bootstrap_peer_ids,
                        &bootstrap_hop_addr,
                        &mut relay_circuit_reserved,
                        &mut relay_hop_pending,
                        &mut hop_listen_after,
                        &relay_listen_attempt_at,
                        &event_tx,
                    );
                    if let Some(when) = kad_bootstrap_after {
                        if Instant::now() >= when {
                            kad_bootstrap_after = None;
                            let _ = swarm.behaviour_mut().kad.bootstrap();
                        }
                    }
                    if let Some((hops, traces)) =
                        onion_rt_poll_ui(swarm.connected_peers().copied())
                    {
                            let _ = event_tx
                            .send(NetworkEvent::OnionRoutes { hops, traces })
                                .await;
                    }
                    let now_h = Instant::now();
                    let due: Vec<PeerId> = hop_listen_after
                        .iter()
                        .filter(|(_, t)| now_h >= **t)
                        .map(|(p, _)| *p)
                        .collect();
                    for p in &due {
                        hop_listen_after.remove(p);
                    }
                    let stale_pending = relay_hop_pending.iter().any(|p| {
                        swarm.is_connected(p) && !relay_circuit_reserved.contains(p)
                    });
                    if !due.is_empty() || stale_pending {
                        ensure_bootstrap_relay_listens(
                            &mut swarm,
                            &bootstrap_peer_ids,
                            &void_bootstraps,
                            &reconnect_targets,
                            &bootstrap_hop_addr,
                            &relay_circuit_reserved,
                            &mut relay_listen_attempt_at,
                            &mut relay_hop_pending,
                            &mut relay_hop_listeners,
                            Duration::from_secs(3),
                            Some(&event_tx),
                        );
                    }
                    for b in &bootstrap_peer_ids {
                        if swarm.is_connected(b)
                            && !relay_peers.contains(b)
                            && !relay_circuit_reserved.contains(b)
                            && !relay_hop_pending.contains(b)
                            && !relay_hop_listeners.contains_key(b)
                            && !relay_listen_attempt_at.contains_key(b)
                        {
                            // Identify сначала: иначе Reserve на полуживом conn.
                            let delay = if bootstrap_identified.contains(b) {
                                Duration::from_millis(1500)
                            } else {
                                Duration::from_secs(3)
                            };
                            hop_listen_after.entry(*b).or_insert(Instant::now() + delay);
                        }
                    }
                }
                event = swarm.select_next_some() => {
                    match event {
                        SwarmEvent::NewListenAddr { address, .. } => {
                            let s = address.to_string();
                            local_listen_addrs.insert(address.clone());
                            // Фильтруем виртуальные интерфейсы (VirtualBox 192.168.56.*,
                            // Docker 172.17.*, link-local 169.254.*) — это адреса, до
                            // которых никто извне не достучится, они только засоряют
                            // список и провоцируют бесполезные dial'ы у соседей.
                            if is_junk_addr(&address) && !s.contains("p2p-circuit") {
                                debug!("🚫 Пропуск виртуального интерфейса: {}", address);
                                continue;
                            }
                            debug!("📡 СЛУШАЮ: {}", address);

                            let is_external = !s.contains("/ip6/") && !s.contains("/0.0.0.0") && !s.contains("/127.0.0.1") || s.contains("p2p-circuit");

                            if is_external {
                                debug!("  (Внешний/Relay): {}/p2p/{}", address, local_peer_id);
                                let _ = event_tx.send(NetworkEvent::NewListenAddr(address.clone())).await;
                                swarm.add_external_address(address.clone());

                                if !s.contains("p2p-circuit") {
                                    let extracted_ip = address.iter().find_map(|p| match p {
                                        libp2p::multiaddr::Protocol::Ip4(ip) => Some(ip.to_string()),
                                        libp2p::multiaddr::Protocol::Ip6(ip) => Some(ip.to_string()),
                                        _ => None,
                                    });
                                    if let Some(ip) = extracted_ip {
                                        let _ = event_tx.send(NetworkEvent::PublicIpConfirmed(ip)).await;
                                    }
                                }
                            }

                            if s.contains("p2p-circuit") {
                                let _ = event_tx.send(NetworkEvent::Status(
                                    "✨ СВЯЗЬ ЧЕРЕЗ RELAY: Вы доступны через посредника (за NAT)!".into()
                                )).await;
                                let relay = relay_peer_id_from_circuit_addr(&address)
                                    .or_else(|| {
                                        bootstrap_peer_ids
                                            .iter()
                                            .copied()
                                            .find(|b| swarm.is_connected(b))
                                    });
                                if let Some(relay) = relay {
                                    if relay_circuit_reserved.insert(relay) {
                                        relay_hop_pending.remove(&relay);
                                        hop_listen_after.remove(&relay);
                                        emit_hop_ready(&event_tx, relay, None);
                                    }
                                }
                            }
                        },

                        SwarmEvent::ListenerClosed {
                            listener_id,
                            addresses,
                            reason,
                        } => {
                            let circuit = addresses.iter().any(is_circuit_addr);
                            let ours = relay_hop_listeners.values().any(|id| *id == listener_id);
                            if circuit || ours {
                                warn!(
                                    "circuit listener closed {:?}: {:?} addrs={:?}",
                                    listener_id, reason, addresses
                                );
                                let mut relays: Vec<PeerId> = addresses
                                    .iter()
                                    .filter_map(relay_peer_id_from_circuit_addr)
                                    .collect();
                                if relays.is_empty() {
                                    relays.extend(
                                        relay_hop_listeners
                                            .iter()
                                            .filter(|(_, id)| **id == listener_id)
                                            .map(|(p, _)| *p),
                                    );
                                }
                                relay_hop_listeners.retain(|_, id| *id != listener_id);
                                for a in &addresses {
                                    local_listen_addrs.remove(a);
                                }
                                for relay in relays {
                                    let was_ready = relay_circuit_reserved.remove(&relay);
                                    relay_hop_pending.remove(&relay);
                                    // Не планируем listen_on через 3 с: это и есть
                                    // спам Reserve в логах ноды.
                                    if was_ready {
                                        let _ = event_tx
                                            .send(NetworkEvent::RelayHopLost { relay })
                                            .await;
                                    }
                                    let _ = event_tx
                                        .send(NetworkEvent::Status(format!(
                                            "⚠ Hop listener closed ({:?})",
                                            reason
                                        )))
                                        .await;
                                }
                            }
                        }

                        SwarmEvent::Behaviour(ChatBehaviourEvent::Mdns(mdns::Event::Discovered(list))) => {
                            for (peer_id, addr) in list {
                                if peer_id == local_peer_id { continue; }
                                // Не трогаем анонсы из виртуальных интерфейсов — они не
                                // ведут к рабочей LAN-связи, только тратят время Dial'а.
                                if is_junk_addr(&addr) {
                                    debug!(
                                        "🚫 mDNS: пропуск виртуального адреса {} (peer {})",
                                        addr,
                                        &peer_id.to_string()[..8]
                                    );
                                    continue;
                                }

                                // Регистрация адреса в Kademlia
                                swarm.behaviour_mut().kad.add_address(&peer_id, addr.clone());

                                // Дозваниваемся и по QUIC, и по TCP: на Windows/NAT QUIC часто на случайном UDP
                                // (конфликт 50001), а пропуск TCP раньше оставлял LAN без соединения, если QUIC не доходил.
                                // Используем DialOpts с NotDialing, чтобы mDNS не дублировал попытки
                                // при нескольких событиях для одного пира.
                                if addr.to_string().contains("quic-v1") {
                                    debug!("🔍 mDNS: найден пир {} (QUIC). Подключаюсь...", &peer_id.to_string()[..8]);
                                } else {
                                    debug!("🔍 mDNS: найден пир {} (TCP). Подключаюсь...", &peer_id.to_string()[..8]);
                                }
                                let mdns_opts = DialOpts::peer_id(peer_id)
                                    .condition(libp2p::swarm::dial_opts::PeerCondition::NotDialing)
                                    .addresses(vec![addr.clone()])
                                    .allocate_new_port()
                                    .build();
                                let _ = swarm.dial(mdns_opts);

                                let _ = event_tx.send(NetworkEvent::MdnsDiscovered(peer_id, addr.clone())).await;
                                peer_addrs.entry(peer_id).or_default().push(addr);
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::Mdns(mdns::Event::Expired(peers))) => {
                            for (peer_id, _) in peers {
                                let _ = event_tx.send(NetworkEvent::MdnsExpired(peer_id)).await;
                            }
                        }

                        SwarmEvent::Behaviour(ChatBehaviourEvent::RequestResponse(libp2p::request_response::Event::Message { peer, message, .. })) => {
                            let now = chrono::Local::now().format("%H:%M:%S").to_string();
                            
                            match message {
                                libp2p::request_response::Message::Request { request, channel, .. } => {
                                    let mut peer = peer;
                                    let inbound_cbor = request.cbor;
                                    let mut request = request.packet;
                                    let mut onion_reply: Option<PeerId> = None;
                                    let mut channel = ReplySlot {
                                        channel: Some(channel),
                                        cbor: inbound_cbor,
                                    };
                                    if matches!(request, V1Packet::Onion { .. } | V1Packet::Onion2 { .. }) {
                                        rr_reply(
                                            &mut swarm,
                                            &mut channel,
                                            None,
                                            V1Packet::Ack,
                                        );
                                    } else {
                                    if matches!(request, V1Packet::OnionDeliver { .. }) {
                                        if let V1Packet::OnionDeliver { body_b64 } =
                                            std::mem::replace(&mut request, V1Packet::Ack)
                                        {
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                None,
                                                V1Packet::Ack,
                                            );
                                            // OnionDeliver (v2) end-to-end зашифрован на X25519-ключ получателя
                                            // (seal_deliver), а onion_keys заполняется только проверенными
                                            // Ed25519-подписью ключами нод (Identify или доверенный BootstrapGossip).
                                            // Не требуем identified_onion_hops: exit-нода при подключении через
                                            // circuit может отправить OnionDeliver на десятки мс раньше прихода её Identify.
                                            let from_hop = bootstrap_peer_ids.contains(&peer)
                                                && onion_keys.contains_key(&peer);
                                            let opened_plain = from_hop
                                                .then(|| crate::onion::b64_decode(&body_b64))
                                                .flatten()
                                                .and_then(|body| {
                                                    let sk = crate::offline_mail::identity_offline_secret(
                                                        &local_key,
                                                    )?;
                                                    let seal = crate::onion::deliver_bytes(&body)?;
                                                    crate::onion::open_deliver(&sk, seal).ok()
                                                });
                                            let opened = opened_plain.as_deref().and_then(decode_v2_mail);
                                            match opened {
                                                Some(V2Mail::Directed { from, packet })
                                                    if from != local_peer_id
                                                        && from != peer
                                                        && !bootstrap_peer_ids.contains(&from)
                                                        && matches!(
                                                            packet,
                                                            V1Packet::Hello { .. } | V1Packet::Ack
                                                        ) =>
                                                {
                                                    if !matches!(packet, V1Packet::Ack) {
                                                        onion_rt_note("in", from, &[peer]);
                                                    }
                                                    onion_reply = Some(from);
                                                    peer = from;
                                                    request = packet;
                                                }
                                                Some(V2Mail::Encrypted { header, ciphertext }) => {
                                                    let found = sessions.iter().find_map(|(p, s)| {
                                                        let mut trial = s.clone();
                                                        trial
                                                            .decrypt_payload(&header, &ciphertext)
                                                            .ok()
                                                            .map(|_| *p)
                                                    });
                                                    if let Some(from) = found {
                                                        if from != local_peer_id
                                                            && !bootstrap_peer_ids.contains(&from)
                                                        {
                                                            onion_rt_note("in", from, &[peer]);
                                                            onion_reply = Some(from);
                                                            peer = from;
                                                            request = V1Packet::Encrypted {
                                                                header,
                                                                ciphertext,
                                                            };
                                                        }
                                                    } else {
                                                        debug!(
                                                            "[{}] 🧅 OnionDeliver V2Mail::Encrypted: не расшифрован ни одной из {} сессий — игнор",
                                                            now,
                                                            sessions.len()
                                                        );
                                                    }
                                                }
                                                Some(V2Mail::Mailbox { .. }) => {
                                                    if let Some(plain) = opened_plain.as_deref() {
                                                        match settle_mailbox_onion_plain(
                                                            &mut swarm,
                                                            &local_key,
                                                            local_peer_id,
                                                            plain,
                                                        ) {
                                                            MailboxOnionIn::StoreAck {
                                                                dest,
                                                                recipient,
                                                                message_id,
                                                            } => {
                                                                debug!(
                                                                    "[{}] ✅ 🧅 OfflineMailboxStore Ack {}",
                                                                    now,
                                                                    &message_id[..8.min(message_id.len())]
                                                                );
                                                                let item_id = resolve_outer_item_id(&message_id);
                                                                stored_mail_ids
                                                                    .entry((recipient, item_id))
                                                                    .or_default()
                                                                    .insert(dest);
                                                                flush_pending_relay_for_peer(
                                                                    &mut swarm,
                                                                    &mut pending_relay,
                                                                    &mut pending_relay_gates,
                                                                    &mut outbound_mailbox_stores,
                                                                    dest,
                                                                    &write_grants,
                                                                );
                                                            }
                                                            MailboxOnionIn::Deliver(envelopes) => {
                                                                debug!(
                                                                    "[{}] 📬 🧅 OfflineMailboxDeliver: {} конверт(ов)",
                                                                    now,
                                                                    envelopes.len()
                                                                );
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::OfflineMailbox(
                                                                        envelopes,
                                                                    ))
                                                                    .await;
                                                                fetch_mailbox_after = Some(
                                                                    Instant::now()
                                                                        + Duration::from_millis(500),
                                                                );
                                                            }
                                                            MailboxOnionIn::NotMailbox
                                                            | MailboxOnionIn::Handled => {}
                                                        }
                                                    }
                                                    request = V1Packet::Ack;
                                                }
                                                _ => {
                                                    let reason = if !from_hop {
                                                        "неизвестный hop (нет в bootstrap/onion_keys)"
                                                    } else if opened_plain.is_none() {
                                                        "open_deliver не расшифрован"
                                                    } else {
                                                        "decode_v2_mail / тип кадра не подошёл"
                                                    };
                                                    warn!(
                                                        "[{}] 🧅 OnionDeliver от {} отброшен ({})",
                                                        now,
                                                        &peer.to_string()[..8.min(peer.to_string().len())],
                                                        reason
                                                    );
                                                }
                                            }
                                        }
                                    }
                                    if matches!(request, V1Packet::OnionDrop { .. }) {
                                        if let V1Packet::OnionDrop { src, packet } =
                                            std::mem::replace(&mut request, V1Packet::Ack)
                                        {
                                        rr_reply(
                                            &mut swarm,
                                            &mut channel,
                                            None,
                                            V1Packet::Ack,
                                        );
                                        let from_hop = identified_onion_hops.contains(&peer)
                                            && bootstrap_peer_ids.contains(&peer)
                                            && onion_keys.contains_key(&peer);
                                        let inner_allowed = matches!(
                                            *packet,
                                            V1Packet::Hello { .. }
                                                | V1Packet::Encrypted { .. }
                                                | V1Packet::Ack
                                        );
                                        if !from_hop || !inner_allowed {
                                            warn!(
                                                "[{}] 🧅 OnionDrop от {} отброшен ({})",
                                                now,
                                                &peer.to_string()[..8.min(peer.to_string().len())],
                                                if from_hop {
                                                    "недопустимый тип внутри"
                                                } else {
                                                    "отправитель не onion-hop"
                                                }
                                            );
                                        } else if let Ok(src_pid) = src.parse::<PeerId>() {
                                            if src_pid != local_peer_id
                                                && src_pid != peer
                                                && !bootstrap_peer_ids.contains(&src_pid)
                                            {
                                                if !matches!(*packet, V1Packet::Ack) {
                                                    onion_rt_note("in", src_pid, &[peer]);
                                                }
                                                onion_reply = Some(src_pid);
                                                peer = src_pid;
                                                request = *packet;
                                            }
                                        }
                                        }
                                    }
                                    match request {
                                        V1Packet::BootstrapGossip { addrs, onion_keys: hints } => {
                                            let their_set: HashSet<&str> =
                                                addrs.iter().map(|s| s.as_str()).collect();
                                            let gossip_trusted =
                                                configured_bootstrap_ids.contains(&peer);
                                            let before_bootstraps: HashSet<String> = void_bootstraps
                                                .iter()
                                                .map(|a| a.to_string())
                                                .collect();
                                            let hint_added = if gossip_trusted {
                                                ingest_onion_hints(
                                                    &hints,
                                                    &mut onion_keys,
                                                    &mut onion_key_sigs,
                                                    &mut bootstrap_peer_ids,
                                                    &mut void_bootstraps,
                                                    &mut swarm,
                                                    local_peer_id,
                                                    &identified_onion_hops,
                                                    &mut onion_descs,
                                                )
                                            } else {
                                                if !hints.is_empty() {
                                                    debug!(
                                                        "VOID: BootstrapGossip onion_keys от {} — не из vault, игнор",
                                                        &peer.to_string()[..8.min(peer.to_string().len())]
                                                    );
                                                }
                                                0
                                            };
                                            if gossip_trusted {
                                                if let Some(valid) =
                                                    validate_bootstrap_gossip_addrs(&addrs)
                                                {
                                                    let parsed: Vec<Multiaddr> = valid
                                                        .iter()
                                                        .filter_map(|s| s.parse().ok())
                                                        .collect();
                                                    let _ = merge_bootstraps_into_swarm(
                                                        &mut swarm,
                                                        &mut void_bootstraps,
                                                        &mut bootstrap_peer_ids,
                                                        &parsed,
                                                        false,
                                                    );
                                                }
                                            }
                                            let newly_learned: Vec<String> = void_bootstraps
                                                .iter()
                                                .map(|a| a.to_string())
                                                .filter(|s| !before_bootstraps.contains(s))
                                                .collect();
                                            if hint_added > 0 || !newly_learned.is_empty() {
                                                onion_rt_set_keys(
                                                    onion_keys.clone(),
                                                    bootstrap_peer_ids.clone(),
                                                    local_peer_id,
                                                );
                                                onion_rt_set_hop_addrs(bootstrap_addrs_by_peer(
                                                    &void_bootstraps,
                                                ));
                                                dial_missing_bootstraps(
                                                    &mut swarm,
                                                    &bootstrap_peer_ids,
                                                    &void_bootstraps,
                                                );
                                            }
                                            if !newly_learned.is_empty() {
                                                fanout_bootstrap_gossip(
                                                    &mut swarm,
                                                    local_peer_id,
                                                    &bootstrap_peer_ids,
                                                    newly_learned.clone(),
                                                    collect_onion_hints(
                                                        &onion_keys,
                                                        &onion_key_sigs,
                                                        &void_bootstraps,
                                                        &onion_descs,
                                                    ),
                                                    Some(peer),
                                                );
                                                let _ = event_tx
                                                    .send(NetworkEvent::BootstrapsLearned(
                                                        newly_learned,
                                                    ))
                                                    .await;
                                            }
                                            let our_extra: Vec<String> = void_bootstraps
                                                .iter()
                                                .map(|a| a.to_string())
                                                .filter(|s| !their_set.contains(s.as_str()))
                                                .collect();
                                            let their_hints: HashSet<(&str, &str, u64)> = hints
                                                .iter()
                                                .map(|h| {
                                                    (h.peer_id.as_str(), h.pk_hex.as_str(), h.epoch)
                                                })
                                                .collect();
                                            let our_hints: Vec<OnionHopHint> =
                                                collect_onion_hints(
                                                    &onion_keys,
                                                    &onion_key_sigs,
                                                    &void_bootstraps,
                                                    &onion_descs,
                                                )
                                                .into_iter()
                                                .filter(|h| {
                                                    !their_hints.contains(&(
                                                        h.peer_id.as_str(),
                                                        h.pk_hex.as_str(),
                                                        h.epoch,
                                                    ))
                                                })
                                                .collect();
                                            let recently_replied = gossip_replied_peers
                                                .get(&peer)
                                                .is_some_and(|t| {
                                                    t.elapsed() < Duration::from_secs(30)
                                                });
                                            if !recently_replied
                                                && (!our_extra.is_empty() || !our_hints.is_empty())
                                            {
                                                gossip_replied_peers.insert(peer, Instant::now());
                                                let _ = rr_send(
                                                    &mut swarm,
                                                    &peer,
                                                    V1Packet::BootstrapGossip {
                                                        addrs: our_extra,
                                                        onion_keys: our_hints,
                                                    },
                                                );
                                            }
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::OfflineMailboxStore {
                                            recipient,
                                            envelopes,
                                        } => {
                                            // С bootstrap ящики держит нода. В чистой LAN —
                                            // та же частота и квота загрузчика, что на ноде.
                                            let bytes: usize =
                                                envelopes.iter().map(|e| e.ct.len()).sum();
                                            let admitted = if !bootstrap_peer_ids.is_empty()
                                                || !lan_store_rate.allow(
                                                    &peer.to_string(),
                                                    envelopes.len(),
                                                    bytes,
                                                ) {
                                                Vec::new()
                                            } else {
                                                lan_uploader_quota.admit(
                                                    &recipient,
                                                    &peer.to_string(),
                                                    &envelopes,
                                                )
                                            };
                                            if admitted.is_empty() && !envelopes.is_empty() {
                                                rr_reply(
                                                    &mut swarm,
                                                    &mut channel,
                                                    onion_reply,
                                                    V1Packet::OfflineMailboxDeliver {
                                                        envelopes: Vec::new(),
                                                    },
                                                );
                                            } else {
                                                if RelayMailbox::merge(
                                                    &mut relay_mail_store,
                                                    &recipient,
                                                    admitted,
                                                ) {
                                                    let _ = RelayMailbox::save(&relay_mail_store);
                                                }
                                                rr_reply(
                                                    &mut swarm,
                                                    &mut channel,
                                                    onion_reply,
                                                    V1Packet::Ack,
                                                );
                                            }
                                        }
                                        V1Packet::MailboxChallengeRequest { recipient } => {
                                            let response = match recipient.parse::<PeerId>() {
                                                Ok(id) => {
                                                    let (nonce, ts) = lan_mailbox_challenges
                                                        .issue(id, mailbox_query_now());
                                                    V1Packet::MailboxChallenge { nonce, ts }
                                                }
                                                Err(_) => V1Packet::Ack,
                                            };
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                response,
                                            );
                                        }
                                        V1Packet::MailboxChallenge { .. } => {
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::OfflineMailboxQuery {
                                            recipient,
                                            ts,
                                            nonce,
                                            sig,
                                        } => {
                                            // Выдача удаляет почту. Подпись получателя,
                                            // не PeerId TCP: через onion exit — чужой.
                                            // Порциями: иначе один Deliver со всеми
                                            // voice_chunk не влезает в лимит JSON response.
                                            let own = recipient.parse::<PeerId>().ok().is_some_and(|id| {
                                                lan_mailbox_challenges.authorize(
                                                    &id,
                                                    ts,
                                                    &nonce,
                                                    &sig,
                                                    mailbox_query_now(),
                                                )
                                            });
                                                                                        let envs = if own {
                                                RelayMailbox::take_batch(
                                                    &mut relay_mail_store,
                                                    &recipient,
                                                    crate::relay_mailbox::DELIVER_BATCH_PLAIN_BYTES,
                                                )
                                            } else {
                                                Vec::new()
                                            };
                                            if !envs.is_empty() {
                                                let _ = RelayMailbox::save(&relay_mail_store);
                                            }
                                            let response = if envs.is_empty() {
                                                V1Packet::Ack
                                            } else {
                                                V1Packet::OfflineMailboxDeliver { envelopes: envs }
                                            };
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                response,
                                            );
                                        }
                                        V1Packet::OfflineMailboxDeliver { .. } => {
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::PrekeyPut { .. }
                                        | V1Packet::PrekeyGet { .. }
                                        | V1Packet::PrekeyOffer { .. } => {
                                            // Prekey directory lives on bootstrap; peers Ack.
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::DialBack { circuit_addrs } => {
                                            // Только живая E2EE-сессия и circuit через vault-bootstrap
                                            // (С-6). OnionDrop сюда не доходит (К-1).
                                            let accepted = onion_reply.is_none()
                                                && sessions.contains_key(&peer);
                                            if accepted {
                                                let mut hints: Vec<Multiaddr> = circuit_addrs
                                                    .iter()
                                                    .filter_map(|s| s.parse().ok())
                                                    .filter(|a: &Multiaddr| {
                                                        is_circuit_addr(a)
                                                            && !is_junk_addr(a)
                                                            && circuit_via_known_relay(
                                                                a,
                                                                &bootstrap_peer_ids,
                                                            )
                                                    })
                                                    .collect();
                                                hints.sort_by(|a, b| {
                                                    a.to_string().cmp(&b.to_string())
                                                });
                                                hints.dedup();
                                                if !hints.is_empty() {
                                                    let list = reconnect_targets
                                                        .entry(peer)
                                                        .or_default();
                                                    for h in &hints {
                                                        if !list.contains(h) {
                                                            list.insert(0, h.clone());
                                                        }
                                                    }
                                                    dial_peer_with_condition(
                                                        &mut swarm,
                                                        peer,
                                                        hints,
                                                        &void_bootstraps,
                                                        libp2p::swarm::dial_opts::PeerCondition::Always,
                                                        false,
                                                    );
                                                }
                                                dial_peer_live_circuits(
                                                    &mut swarm,
                                                    peer,
                                                    &void_bootstraps,
                                                    false,
                                                );
                                                debug!(
                                                    "[{}] ↩ DialBack от {} — обратный circuit dial",
                                                    now,
                                                    &peer.to_string()[..8]
                                                );
                                            } else {
                                                debug!(
                                                    "[{}] DialBack от {} — игнор (нет E2EE или onion)",
                                                    now,
                                                    &peer.to_string()[..8]
                                                );
                                            }
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::Hello {
                                            public_key,
                                            ephemeral_key,
                                            transport_sig,
                                            transport_pubkey_pb,
                                            caps,
                                            ts,
                                            nonce,
                                            kem_ek,
                                            kem_ct,
                                            pq_sig,
                                        } => {
                                            if peer != local_peer_id {
                                                let hello_bind = verify_hello_transport_binding(
                                                    peer,
                                                    local_peer_id,
                                                    &public_key,
                                                    &ephemeral_key,
                                                    transport_sig.as_slice(),
                                                    transport_pubkey_pb.as_slice(),
                                                    ts,
                                                    &nonce,
                                                    caps,
                                                );
                                                if hello_bind.is_some_and(|b| {
                                                    crate::protocol::hello_bind_ok(
                                                        b,
                                                        caps,
                                                        onion_reply.is_some(),
                                                    )
                                                }) {
                                                    note_peer_wire(peer, caps);
                                                }
                                                if hello_bind.is_none_or(|b| {
                                                    !crate::protocol::hello_bind_ok(
                                                        b,
                                                        caps,
                                                        onion_reply.is_some(),
                                                    )
                                                }) {
                                                    debug!(
                                                        "[{}] ❌ E2EE: Hello от {} без bind v3 и AAD — игнор.",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                    rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                                } else if ts == 0 && sessions.contains_key(&peer) {
                                                    debug!(
                                                        "[{}] E2EE: Hello без ts от {} — живую сессию не сбрасываю",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        V1Packet::Ack,
                                                    );
                                                } else if !hello_replay.note_fresh(peer, &ephemeral_key) {
                                                    warn!(
                                                        "[{}] 🔁 E2EE: повтор Hello от {} (тот же эфемерный ключ) — игнор, сессию не трогаю",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        V1Packet::Ack,
                                                    );
                                                } else if should_ignore_incoming_hello_as_stale_reply(
                                                    pending_handshakes.contains_key(&peer),
                                                    !kem_ct.is_empty(),
                                                ) {
                                                    debug!(
                                                        "[{}] 🔁 E2EE: запоздалый ответ Hello от {} (kem_ct без pending) — живую сессию не трогаю",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        V1Packet::Ack,
                                                    );
                                                } else if pending_handshakes.contains_key(&peer)
                                                    && (caps & crate::protocol::HELLO_CAP_PQ != 0)
                                                    && kem_ct.is_empty()
                                                    && local_peer_id < peer
                                                {
                                                    debug!(
                                                        "[{}] ⏳ E2EE: встречный Hello от {} при активном pending (мы initiator) — ждём ответ",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        V1Packet::Ack,
                                                    );
                                                } else if pending_handshakes.contains_key(&peer)
                                                    && (caps & crate::protocol::HELLO_CAP_PQ == 0
                                                        || !kem_ct.is_empty())
                                                {
                                                    let (local_ephem_secret, kem_dk) =
                                                        pending_handshakes.remove(&peer).expect("checked");
                                                    handshake_started.remove(&peer);
                                                    drop_e2ee_session(
                                                        &mut sessions,
                                                        &mut session_established_at,
                                                        peer,
                                                    );
                                                    let remote_static_pub =
                                                        crypto::PublicKey::from(public_key);
                                                    remember_peer_prekey(
                                                        &mut peer_prekeys,
                                                        &event_tx,
                                                        peer,
                                                        public_key,
                                                    )
                                                    .await;
                                                    let remote_ephem_pub =
                                                        crypto::PublicKey::from(ephemeral_key);
                                                    let Some(mut session) = initiator_session(
                                                        &local_static,
                                                        &remote_static_pub,
                                                        local_ephem_secret,
                                                        &remote_ephem_pub,
                                                        &kem_dk,
                                                        caps,
                                                        &kem_ek,
                                                        &kem_ct,
                                                        &pq_sig,
                                                        peer,
                                                        local_peer_id,
                                                        &public_key,
                                                        &ephemeral_key,
                                                        ts,
                                                        &nonce,
                                                        &transport_pubkey_pb,
                                                    ) else {
                                                        rr_reply(
                                                            &mut swarm,
                                                            &mut channel,
                                                            onion_reply,
                                                            V1Packet::Ack,
                                                        );
                                                        continue;
                                                    };
                                                    session.bind_peers(
                                                        &local_peer_id.to_bytes(),
                                                        &peer.to_bytes(),
                                                    );
                                                    session.enable_header_aad();
                                                    put_e2ee_session(
                                                        &mut sessions,
                                                        &mut session_established_at,
                                                        peer,
                                                        session,
                                                    );
                                                    session_unacked_retries.remove(&peer);
                                                    if ts > 0 {
                                                        last_hello_ts.insert(peer, ts);
                                                    }
                                                    debug!(
                                                        "[{}] 🤝 E2EE: сессия (onion Hello) с {}",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        V1Packet::Ack,
                                                    );
                                                    if !bootstrap_peer_ids.contains(&peer)
                                                        && swarm.is_connected(&peer)
                                                    {
                                                        send_dial_back_hint(
                                                            &mut swarm,
                                                            peer,
                                                            local_peer_id,
                                                            &void_bootstraps,
                                                            &local_listen_addrs,
                                                        );
                                                    }
                                                    flush_pending_encrypted_messages(
                                                        &mut swarm,
                                                        &mut sessions,
                                                        &mut outbound_msg_requests,
                                                        &mut outbound_delete_requests,
                                                        &event_tx,
                                                        peer,
                                                        &mut pending_messages,
                                                        &now,
                                                    )
                                                    .await;
                                                } else if incoming_hello_is_older_ts(
                                                    last_hello_ts.get(&peer).copied(),
                                                    ts,
                                                ) {
                                                    debug!(
                                                        "[{}] 🔁 E2EE: устаревший Hello от {} (ts={}) — игнор, сессию не трогаю",
                                                        now,
                                                        &peer.to_string()[..8],
                                                        ts
                                                    );
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        V1Packet::Ack,
                                                    );
                                                } else {
                                                // Входящий Hello Request: всегда responder.
                                                // Не flush'аем pending — initiator ещё без сессии,
                                                // Encrypted прилетит ему раньше Hello-ответа и
                                                // снесёт ratchet (текст теряется, файлы живут).
                                                if sessions.contains_key(&peer) {
                                                    debug!(
                                                        "[{}] 🔄 E2EE: сброс сессии с {} (новый Hello)",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                    drop_e2ee_session(
                                                        &mut sessions,
                                                        &mut session_established_at,
                                                        peer,
                                                    );
                                                }
                                                pending_handshakes.remove(&peer);
                                                handshake_started.remove(&peer);
                                                session_unacked_retries.remove(&peer);
                                                if ts > 0 {
                                                    last_hello_ts.insert(peer, ts);
                                                }

                                                let remote_static_pub = crypto::PublicKey::from(public_key);
                                                remember_peer_prekey(
                                                    &mut peer_prekeys,
                                                    &event_tx,
                                                    peer,
                                                    public_key,
                                                )
                                                .await;
                                                let remote_ephem_pub = crypto::PublicKey::from(ephemeral_key);
                                                let local_ephem_secret = crypto::StaticSecret::random_from_rng(&mut rand::rngs::OsRng);
                                                let local_ephem_pub = crypto::PublicKey::from(&local_ephem_secret);
                                                let opened = if caps & crate::protocol::HELLO_CAP_PQ != 0 {
                                                    if kem_ek.len() != void_session::kem::EK_LEN
                                                        || !crate::protocol::hello_pq_ok(
                                                            peer,
                                                            local_peer_id,
                                                            &public_key,
                                                            &ephemeral_key,
                                                            ts,
                                                            &nonce,
                                                            caps,
                                                            &kem_ek,
                                                            &kem_ct,
                                                            &pq_sig,
                                                            &transport_pubkey_pb,
                                                        )
                                                    {
                                                        None
                                                    } else {
                                                        void_session::kem::encapsulate(&kem_ek).map(|(ct, ss)| {
                                                            let mut session = crypto::SecureSession::new_responder_kem(
                                                                &local_static,
                                                                &remote_static_pub,
                                                                &remote_ephem_pub,
                                                                local_ephem_secret,
                                                                Some(&ss),
                                                            );
                                                            enable_peer_header_enc(&mut session, caps);
                                                            (session, ct)
                                                        })
                                                    }
                                                } else {
                                                    let mut session = crypto::SecureSession::new_responder(
                                                        &local_static,
                                                        &remote_static_pub,
                                                        &remote_ephem_pub,
                                                        local_ephem_secret,
                                                    );
                                                    enable_peer_header_enc(&mut session, caps);
                                                    Some((session, Vec::new()))
                                                };
                                                let Some((mut session, kem_ct_reply)) = opened else {
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        V1Packet::Ack,
                                                    );
                                                    continue;
                                                };
                                                session.bind_peers(
                                                    &local_peer_id.to_bytes(),
                                                    &peer.to_bytes(),
                                                );
                                                session.enable_header_aad();
                                                put_e2ee_session(
                                                    &mut sessions,
                                                    &mut session_established_at,
                                                    peer,
                                                    session,
                                                );
                                                debug!(
                                                    "[{}] 🤝 E2EE: Сессия (responder) создана с {}",
                                                    now,
                                                    &peer.to_string()[..8]
                                                );
                                                if let Some(my_hello) = build_v1_hello(
                                                    &local_key,
                                                    local_peer_id,
                                                    peer,
                                                    my_public_key,
                                                    local_ephem_pub,
                                                    &kem_ct_reply,
                                                ) {
                                                    rr_reply(
                                                        &mut swarm,
                                                        &mut channel,
                                                        onion_reply,
                                                        my_hello.packet,
                                                    );
                                                }
                                                }
                                            }
                                        }
                                        V1Packet::Encrypted { header, ciphertext } => {
                                            let mut response_channel = channel;
                                            let mut send_ack = false;
                                            if let Some(session) = sessions.get_mut(&peer) {
                                                match session.decrypt_payload(&header, &ciphertext) {
                                                    Ok(plaintext) => {
                                                        last_peer_decrypted_at
                                                            .insert(peer, Instant::now());
                                                        session_unacked_retries.remove(&peer);
                                                        if let Some(ctrl) =
                                                            file_transfer::try_decode_e2ee_file_ctrl(
                                                                &plaintext,
                                                            )
                                                        {
                                                            match ctrl {
                                                                file_transfer::FilePacket::Offer {
                                                                    transfer_id,
                                                                    filename,
                                                                    total_size,
                                                                    total_chunks,
                                                                    sha256,
                                                                    kind,
                                                                } => {
                                                                    if file_transfer::validate_file_offer(
                                                                        &filename,
                                                                        total_size,
                                                                        total_chunks,
                                                                    )
                                                                    .is_ok()
                                                                    {
                                                                        let safe = file_transfer::safe_filename(
                                                                            &filename,
                                                                        );
                                                                        let resume = incoming_transfers
                                                                            .get(&transfer_id)
                                                                            .is_some_and(|inc| {
                                                                                inc.received_count > 0
                                                                                    && inc.total_size
                                                                                        == total_size
                                                                                    && inc.total_chunks
                                                                                        == total_chunks
                                                                                    && inc.sha256 == sha256
                                                                                    && inc.filename == safe
                                                                            });
                                                                        if !resume {
                                                                            incoming_transfers.insert(
                                                                                transfer_id,
                                                                                file_transfer::IncomingTransfer::new(
                                                                                    peer,
                                                                                    transfer_id,
                                                                                    safe.clone(),
                                                                                    total_size,
                                                                                    total_chunks,
                                                                                    sha256,
                                                                                    kind,
                                                                                ),
                                                                            );
                                                                        }
                                                                        if let Some(inc) = incoming_transfers
                                                                            .get_mut(&transfer_id)
                                                                        {
                                                                            inc.save_dir = Some(
                                                                                if file_transfer::is_voice_filename(
                                                                                    &safe,
                                                                                ) {
                                                                                    file_transfer::voice_dir_absolute()
                                                                                        .display()
                                                                                        .to_string()
                                                                                } else {
                                                                                    file_transfer::file_cache_dir()
                                                                                        .display()
                                                                                        .to_string()
                                                                                },
                                                                            );
                                                                        }
                                                                        let accept =
                                                                            file_transfer::FilePacket::Accept {
                                                                                transfer_id,
                                                                            };
                                                                        let _ = send_e2ee_file_ctrl(
                                                                            &mut swarm,
                                                                            &mut sessions,
                                                                            peer,
                                                                            &accept,
                                                                        );
                                                                        if swarm.is_connected(&peer) {
                                                                            swarm
                                                                                .behaviour_mut()
                                                                                .file_rr
                                                                                .send_request(&peer, accept);
                                                                        }
                                                                        let _ = event_tx
                                                                            .send(NetworkEvent::FileOffer {
                                                                                transfer_id,
                                                                                from: peer,
                                                                                filename: safe,
                                                                                total_size,
                                                                                kind,
                                                                            })
                                                                            .await;
                                                                        if total_chunks == 0 {
                                                                            let _ = apply_incoming_file_chunk(
                                                                                transfer_id,
                                                                                0,
                                                                                Vec::new(),
                                                                                peer,
                                                                                &now,
                                                                                &mut incoming_transfers,
                                                                                &event_tx,
                                                                                &file_cache_key,
                                                                            )
                                                                            .await;
                                                                        }
                                                                    }
                                                                }
                                                                file_transfer::FilePacket::Accept {
                                                                    transfer_id,
                                                                } => {
                                                                    if let Some(t) = outgoing_transfers
                                                                        .get_mut(&transfer_id)
                                                                    {
                                                                        t.accepted = true;
                                                                        t.chunk_inflight = false;
                                                                        t.last_chunk_at = Instant::now()
                                                                            - file_transfer::DIRECT_CHUNK_DELAY;
                                                                    }
                                                                    complete_empty_outgoing_file(
                                                                        transfer_id,
                                                                        &mut outgoing_transfers,
                                                                        &event_tx,
                                                                    )
                                                                    .await;
                                                                }
                                                                file_transfer::FilePacket::Reject {
                                                                    transfer_id,
                                                                    reason,
                                                                } => {
                                                                    outgoing_transfers.remove(&transfer_id);
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::FileError {
                                                                            transfer_id,
                                                                            reason: format!(
                                                                                "Отклонено: {}",
                                                                                reason
                                                                            ),
                                                                        })
                                                                        .await;
                                                                }
                                                                file_transfer::FilePacket::Cancel {
                                                                    transfer_id,
                                                                } => {
                                                                    incoming_transfers.remove(&transfer_id);
                                                                    outgoing_transfers.remove(&transfer_id);
                                                                }
                                                                file_transfer::FilePacket::Request {
                                                                    transfer_id,
                                                                } => {
                                                                    let _ = event_tx
                                                                        .send(
                                                                            NetworkEvent::FileResendRequest {
                                                                                from: peer,
                                                                                transfer_id,
                                                                            },
                                                                        )
                                                                        .await;
                                                                }
                                                                _ => {}
                                                            }
                                                            send_ack = true;
                                                        } else if let Some((tid, idx, pdata)) =
                                                            file_transfer::try_decode_e2ee_file_chunk_frame(
                                                                &plaintext,
                                                            )
                                                        {
                                                            let voice_outcome = apply_incoming_file_chunk(
                                                                tid,
                                                                idx,
                                                                pdata,
                                                                peer,
                                                                &now,
                                                                &mut incoming_transfers,
                                                                &event_tx,
                                                                &file_cache_key,
                                                            )
                                                            .await;
                                                            if let Some((vtid, vok)) = voice_outcome {
                                                                if let Some(ack_json) = build_voice_ack_json(
                                                                    &transfer_id_to_hex(&vtid),
                                                                    vok,
                                                                ) {
                                                                    let _ = send_encrypted_chat_payload(
                                                                        &mut swarm,
                                                                        &mut sessions,
                                                                        &mut outbound_msg_requests,
                                                                        &mut outbound_delete_requests,
                                                                        &event_tx,
                                                                        peer,
                                                                        ack_json,
                                                                        None,
                                                                        &now,
                                                                    )
                                                                    .await;
                                                                }
                                                            }
                                                            send_ack = true;
                                                        } else if let Some(frame) =
                                                            parse_decrypted_chat_frame(&plaintext)
                                                        {
                                                            match frame {
                                                                DecryptedChatFrame::Message(msg) => {
                                                                    debug!(
                                                                        "[{}] 🔒 E2EE: Сообщение ДЕШИФРОВАНО от {}",
                                                                        now,
                                                                        &peer.to_string()[..8]
                                                                    );
                                                                    let delivered_id = msg.id.clone();
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::ChatMessage(msg))
                                                                        .await;
                                                                    send_e2ee_delivered_receipt(
                                                                        &mut swarm,
                                                                        &mut sessions,
                                                                        &mut outbound_msg_requests,
                                                                        &mut outbound_delete_requests,
                                                                        &event_tx,
                                                                        peer,
                                                                        &delivered_id,
                                                                        &now,
                                                                    )
                                                                    .await;
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::QueueGrant {
                                                                    queue_id,
                                                                    write_token,
                                                                    expiry,
                                                                } => {
                                                                    queue_store_clear_for_queue(queue_id);
                                                                    write_grants.insert(
                                                                        peer,
                                                                        crate::queue_mail::QueueGrant {
                                                                            queue_id,
                                                                            write_token,
                                                                            expiry,
                                                                        },
                                                                    );
                                                                    let record = crate::queue_mail::ContactQueueRecord::assemble(
                                                                        owned_queues.get(&peer),
                                                                        prev_queues.get(&peer),
                                                                        write_grants.get(&peer),
                                                                    );
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::ContactQueueUpdated {
                                                                            peer,
                                                                            record,
                                                                        })
                                                                        .await;
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::Delivered {
                                                                    message_ids,
                                                                } => {
                                                                    outbound_msg_requests.retain(|_, (p, id, _)| {
                                                                        !(*p == peer && message_ids.contains(id))
                                                                    });
                                                                    for message_id in message_ids {
                                                                        let _ = event_tx
                                                                            .send(NetworkEvent::MessageDelivered {
                                                                                peer,
                                                                                message_id,
                                                                            })
                                                                            .await;
                                                                    }
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::VoiceAck {
                                                                    transfer_id,
                                                                    ok,
                                                                } => {
                                                                    if let Some(tid) =
                                                                        transfer_id_from_hex(&transfer_id)
                                                                    {
                                                                        let _ = event_tx
                                                                            .send(NetworkEvent::VoiceAck {
                                                                                peer,
                                                                                transfer_id: tid,
                                                                                ok,
                                                                            })
                                                                            .await;
                                                                    }
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::Delete {
                                                                    message_ids,
                                                                } => {
                                                                    let (deleted, missing) =
                                                                        chat_messages.apply_incoming_delete(
                                                                            peer,
                                                                            &message_ids,
                                                                        );
                                                                    if let Some(ch) = response_channel.take() {
                                                                        response_channel.channel =
                                                                            send_delete_ack_response(
                                                                                session,
                                                                                ch,
                                                                                response_channel.cbor,
                                                                                &mut swarm,
                                                                                &deleted,
                                                                                &missing,
                                                                            );
                                                                    }
                                                                }
                                                                DecryptedChatFrame::DeleteAck => {
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::Read {
                                                                    message_ids,
                                                                } => {
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::MessageRead {
                                                                            peer,
                                                                            message_ids,
                                                                        })
                                                                        .await;
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::GroupSync {
                                                                    group_id,
                                                                    group_name,
                                                                    creator_id,
                                                                    members,
                                                                    version,
                                                                    sig,
                                                                    creator_pubkey_pb,
                                                                    mls,
                                                                } => {
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::GroupSync {
                                                                            from: peer,
                                                                            group_id,
                                                                            group_name,
                                                                            creator_id,
                                                                            members,
                                                                            version,
                                                                            sig,
                                                                            creator_pubkey_pb,
                                                                            mls,
                                                                        })
                                                                        .await;
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::GroupLeave {
                                                                    group_id,
                                                                    peer_id,
                                                                } => {
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::GroupLeave {
                                                                            from: peer,
                                                                            group_id,
                                                                            peer_id,
                                                                        })
                                                                        .await;
                                                                    send_ack = true;
                                                                }
                                                                DecryptedChatFrame::GroupDelete {
                                                                    group_id,
                                                                } => {
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::GroupDelete {
                                                                            from: peer,
                                                                            group_id,
                                                                        })
                                                                        .await;
                                                                    send_ack = true;
                                                                }
                                                            }
                                                        } else {
                                                            // Расшифровали, но кадр не chat/file —
                                                            // всё равно Ack, иначе отправитель
                                                            // крутит ○ и на OutFailure шлёт дубликат.
                                                            debug!(
                                                                "[{}] ⚠ E2EE: неизвестный plaintext от {} ({} б) — Ack",
                                                                now,
                                                                &peer.to_string()[..8],
                                                                plaintext.len()
                                                            );
                                                            send_ack = true;
                                                        }
                                                    }
                                                    Err(_) => {
                                                        if onion_reply.is_some() {
                                                            // `src` в OnionDrop не аутентифицирован:
                                                            // никаких ответов и flush на заявленного автора.
                                                            debug!(
                                                                "[{}] ❌ E2EE: onion-кадр не расшифровался от {} — игнор, сессию не трогаю",
                                                                now,
                                                                &peer.to_string()[..8]
                                                            );
                                                        } else {
                                                        debug!(
                                                            "[{}] ❌ E2EE: Ошибка дешифровки от {}. Сбрасываю...",
                                                            now,
                                                            &peer.to_string()[..8]
                                                        );
                                                        drop_e2ee_session(
                                                            &mut sessions,
                                                            &mut session_established_at,
                                                            peer,
                                                        );
                                                        // Signal peer to re-handshake (same as no-session).
                                                        let ephem_secret =
                                                            crypto::StaticSecret::random_from_rng(
                                                                &mut rand::rngs::OsRng,
                                                            );
                                                        let ephem_pub =
                                                            crypto::PublicKey::from(&ephem_secret);
                                                        if let Some(hello) = build_v1_hello(
                                                            &local_key,
                                                            local_peer_id,
                                                            peer,
                                                            my_public_key,
                                                            ephem_pub,
                                                            &[],
                                                        ) {
                                                            if let Some(ch) = response_channel.take()
                                                            {
                                                                send_rr_response(
                                                                    &mut swarm,
                                                                    ch,
                                                                    response_channel.cbor,
                                                                    hello.packet,
                                                                );
                                                            }
                                                        }
                                                        if swarm.is_connected(&peer) {
                                                            let _ = ensure_e2ee_handshake_started(
                                                                &mut swarm,
                                                                &local_key,
                                                                local_peer_id,
                                                                my_public_key,
                                                                peer,
                                                                &sessions,
                                                                &mut pending_handshakes,
                                                                &mut handshake_started,
                                                                &now,
                                                                true,
                                                            )
                                                            .await;
                                                        }
                                                        }
                                                    }
                                                }
                                            } else if onion_reply.is_some()
                                                && !reconnect_targets.contains_key(&peer)
                                            {
                                                // Непроверенный `src` из OnionDrop: не начинаем
                                                // handshake с произвольным PeerId по указке hop'а.
                                                debug!(
                                                    "[{}] ⏳ E2EE: onion-кадр от незнакомого {} без сессии — игнор",
                                                    now,
                                                    &peer.to_string()[..8]
                                                );
                                            } else {
                                                debug!(
                                                    "[{}] ⏳ E2EE: нет сессии с {} — отвечаем Hello (без Ack)",
                                                    now,
                                                    &peer.to_string()[..8]
                                                );
                                                let ephem_secret = crypto::StaticSecret::random_from_rng(
                                                    &mut rand::rngs::OsRng,
                                                );
                                                let ephem_pub =
                                                    crypto::PublicKey::from(&ephem_secret);
                                                if let Some(hello) = build_v1_hello(
                                                    &local_key,
                                                    local_peer_id,
                                                    peer,
                                                    my_public_key,
                                                    ephem_pub,
                                                    &[],
                                                ) {
                                                    if let Some(ch) = response_channel.take() {
                                                        send_rr_response(
                                                            &mut swarm,
                                                            ch,
                                                            response_channel.cbor,
                                                            hello.packet,
                                                        );
                                                    }
                                                }
                                                // Also start a real outbound Hello — response
                                                // ephem above is only a signal (secret discarded).
                                                let _ = ensure_e2ee_handshake_started(
                                                    &mut swarm,
                                                    &local_key,
                                                    local_peer_id,
                                                    my_public_key,
                                                    peer,
                                                    &sessions,
                                                    &mut pending_handshakes,
                                                    &mut handshake_started,
                                                    &now,
                                                    false,
                                                )
                                                .await;
                                            }
                                            if send_ack {
                                                if let Some(ch) = response_channel.take() {
                                                    send_rr_response(
                                                        &mut swarm,
                                                        ch,
                                                        response_channel.cbor,
                                                        V1Packet::Ack,
                                                    );
                                                }
                                                // Пир точно умеет расшифровывать — можно
                                                // слить буфер, который ждал конца Hello.
                                                flush_pending_encrypted_messages(
                                                    &mut swarm,
                                                    &mut sessions,
                                                    &mut outbound_msg_requests,
                                                    &mut outbound_delete_requests,
                                                    &event_tx,
                                                    peer,
                                                    &mut pending_messages,
                                                    &now,
                                                )
                                                .await;
                                                flush_pending_read_receipts(
                                                    &mut swarm,
                                                    &mut sessions,
                                                    &mut outbound_msg_requests,
                                                    &mut outbound_delete_requests,
                                                    &event_tx,
                                                    peer,
                                                    &mut pending_read_receipts,
                                                    &now,
                                                )
                                                .await;
                                            }
                                        }
                                        V1Packet::Onion { .. }
                                        | V1Packet::Onion2 { .. }
                                        | V1Packet::OnionDrop { .. }
                                        | V1Packet::OnionDeliver { .. } => {
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::GroupMls {
                                            group_id,
                                            epoch,
                                            body,
                                        } => {
                                            if crate::group::validate_group_id(&group_id)
                                                && !body.is_empty()
                                                && body.len() <= 256 * 1024
                                            {
                                                let _ = event_tx
                                                    .send(NetworkEvent::GroupMls {
                                                        from: peer,
                                                        group_id,
                                                        epoch,
                                                        body,
                                                    })
                                                    .await;
                                            }
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::MlsKeyPackage { group_id, body } => {
                                            if crate::group::validate_group_id(&group_id)
                                                && !body.is_empty()
                                                && body.len() <= 64 * 1024
                                            {
                                                let _ = event_tx
                                                    .send(NetworkEvent::MlsKeyPackage {
                                                        from: peer,
                                                        group_id,
                                                        body,
                                                    })
                                                    .await;
                                            }
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::CreateQueue { .. }
                                        | V1Packet::QueueStore { .. }
                                        | V1Packet::QueueChallengeRequest { .. }
                                        | V1Packet::QueueChallenge { .. }
                                        | V1Packet::QueueQuery { .. }
                                        | V1Packet::QueueDeliver { .. } => {
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                        V1Packet::Ack => {
                                            rr_reply(
                                                &mut swarm,
                                                &mut channel,
                                                onion_reply,
                                                V1Packet::Ack,
                                            );
                                        }
                                    }
                                    } // onion / onion-drop unwrap
                                }
                                libp2p::request_response::Message::Response { request_id, response } => {
                                    if let V1Packet::Hello {
                                        public_key,
                                        ephemeral_key,
                                        transport_sig,
                                        transport_pubkey_pb,
                                        caps,
                                        ts,
                                        nonce,
                                        ..
                                    } = &response.packet
                                    {
                                        if let Some(bind) = verify_hello_transport_binding(
                                            peer,
                                            local_peer_id,
                                            public_key,
                                            ephemeral_key,
                                            transport_sig,
                                            transport_pubkey_pb,
                                            *ts,
                                            nonce,
                                            *caps,
                                        ) {
                                            if crate::protocol::hello_bind_ok(bind, *caps, false) {
                                                note_peer_wire(peer, *caps);
                                            }
                                        }
                                    }
                                    let response = response.packet;
                                    // Любой ответ RR от пира подтверждает, что TCP-канал живой.
                                    bootstrap_rr_timeout_streak.remove(&peer);
                                    // PrekeyPut → ответ. Раньше он игнорировался: если нода
                                    // отклоняла ключ (подпись/срок/запись на диск), клиент
                                    // считал публикацию успешной и молча ждал вечно.
                                    if let Some((boot, expected_pk)) =
                                        outbound_prekey_puts.remove(&request_id)
                                    {
                                        let short_boot = boot.to_string();
                                        let short_boot = &short_boot[..16.min(short_boot.len())];
                                        if matches!(response, V1Packet::Ack) {
                                            // Само-проверка: PrekeyGet на свой PeerId.
                                            let rid = rr_send(
                                                &mut swarm,
                                                &boot,
                                                V1Packet::PrekeyGet {
                                                    peer_id: local_peer_id.to_string(),
                                                },
                                            );
                                            outbound_prekey_self_checks
                                                .insert(rid, (boot, expected_pk));
                                        } else {
                                            warn!(
                                                "VOID: нода {} отклонила PrekeyPut (не Ack)",
                                                short_boot
                                            );
                                            let _ = event_tx
                                                .send(NetworkEvent::Status(format!(
                                                    "❌ Нода {} отклонила prekey — офлайн-письма не уйдут",
                                                    short_boot
                                                )))
                                                .await;
                                        }
                                    }
                                    let mailbox_challenge =
                                        pending_mailbox_challenges.remove(&request_id);
                                    let hop_only = onion_take_outbound(&request_id);
                                    if !matches!(response, V1Packet::Ack) {
                                        if let Some((for_peer, is_new)) =
                                            pending_queue_creates.remove(&request_id)
                                        {
                                            if is_new {
                                                if !queue_ready.contains(&for_peer) {
                                                    owned_queues.remove(&for_peer);
                                                }
                                                queue_offer_due()
                                                    .lock()
                                                    .expect("queue due")
                                                    .insert(for_peer);
                                            }
                                        }
                                        // Нода отказала в QueueStore (например, очередь ещё не
                                        // зарегистрирована на этой ноде после рестарта/смены PeerId):
                                        // сразу откатываемся на OfflineMailboxStore (слот PeerId).
                                        if let Some(entry) =
                                            outbound_mailbox_stores.remove(&request_id)
                                        {
                                            if let Some((qid, env)) = entry.queue_fallback {
                                                if queue_store_mark_rejected(entry.dest, qid) {
                                                    let ds = entry.dest.to_string();
                                                    let rs = entry.recipient.to_string();
                                                    warn!(
                                                        "VOID: нода {} отклонила QueueStore для {} — откат на OfflineMailboxStore",
                                                        &ds[..16.min(ds.len())],
                                                        &rs[..16.min(rs.len())]
                                                    );
                                                }
                                                let recip_str = entry.recipient.to_string();
                                                let fallback_pkt =
                                                    peer_mailbox_packet(&recip_str, &env);
                                                let new_rid =
                                                    rr_send(&mut swarm, &entry.dest, fallback_pkt);
                                                outbound_mailbox_stores.insert(
                                                    new_rid,
                                                    MailboxStoreEntry {
                                                        handoff: entry.handoff,
                                                        recipient: entry.recipient,
                                                        outer_ids: entry.outer_ids,
                                                        dest: entry.dest,
                                                        queue_fallback: None,
                                                    },
                                                );
                                            } else {
                                                let ds = entry.dest.to_string();
                                                let first = entry
                                                    .outer_ids
                                                    .first()
                                                    .map(|s| &s[..8.min(s.len())])
                                                    .unwrap_or("?");
                                                warn!(
                                                    "VOID: нода {} отказала в хранении {} офлайн-конверт(ов) ({}) — повторим позже",
                                                    &ds[..16.min(ds.len())],
                                                    entry.outer_ids.len(),
                                                    first
                                                );
                                                entry.handoff.note_fail();
                                            }
                                            pump_mailbox_stores(
                                                &mut swarm,
                                                &mut outbound_mailbox_stores,
                                            );
                                        }
                                    }
                                    match response {
                                        V1Packet::QueueChallenge { nonce, ts } => {
                                            if let Some((_dest, queue_id)) =
                                                pending_queue_challenges.remove(&request_id)
                                            {
                                                let signed = owned_queues
                                                    .values()
                                                    .chain(prev_queues.values())
                                                    .find(|q| q.queue_id == queue_id)
                                                    .and_then(|q| {
                                                        crate::queue_mail::sign_queue_query(
                                                            q, ts, &nonce,
                                                        )
                                                    });
                                                if let Some(sig) = signed {
                                                    let rid = rr_send(
                                                        &mut swarm,
                                                        &peer,
                                                        V1Packet::QueueQuery {
                                                            queue_id,
                                                            ts,
                                                            nonce,
                                                            sig,
                                                        },
                                                    );
                                                    pending_queue_queries.insert(rid, queue_id);
                                                }
                                            }
                                        }
                                        V1Packet::QueueDeliver { blobs } => {
                                            let queue_id =
                                                pending_queue_queries.remove(&request_id);
                                            let mut envelopes = Vec::new();
                                            for blob in &blobs {
                                                if let Some(env) =
                                                    crate::queue_mail::unpad_queue_blob(blob)
                                                {
                                                    envelopes.push(env);
                                                }
                                            }
                                            if !envelopes.is_empty() {
                                                debug!(
                                                    "[{}] 📬 QueueDeliver от {}: {} конверт(ов)",
                                                    now,
                                                    &peer.to_string()[..8.min(peer.to_string().len())],
                                                    envelopes.len()
                                                );
                                            }
                                            if let Some(queue_id) = queue_id {
                                                if !envelopes.is_empty() {
                                                    note_queue_delivery(
                                                        &mut owned_queues,
                                                        &mut prev_queues,
                                                        &queue_id,
                                                        envelopes.len() as u32,
                                                        crate::offline_mail::prekey_unix_now(),
                                                    );
                                                }
                                                // Непустой батч — сразу запрашиваем следующую пачку
                                                // (строго 1 in-flight на пару (peer, queue_id)), чтобы
                                                // очередь с файлом не сливалась по 8 конвертов в секунду.
                                                if !blobs.is_empty()
                                                    && swarm.is_connected(&peer)
                                                    && !pending_queue_challenges
                                                        .values()
                                                        .any(|(d, q)| *d == peer && *q == queue_id)
                                                {
                                                    let rid = rr_send(
                                                        &mut swarm,
                                                        &peer,
                                                        V1Packet::QueueChallengeRequest {
                                                            queue_id,
                                                        },
                                                    );
                                                    pending_queue_challenges
                                                        .insert(rid, (peer, queue_id));
                                                }
                                            }
                                            if !envelopes.is_empty() {
                                                let _ = event_tx
                                                    .send(NetworkEvent::OfflineMailbox(envelopes))
                                                    .await;
                                            }
                                        }
                                        V1Packet::Ack => {
                                            if let Some(q_peer) =
                                                pending_direct_mailbox_queries.remove(&request_id)
                                            {
                                                let qs = q_peer.to_string();
                                                debug!(
                                                    "[mailbox] 📭 Ack от {}: слот пуст (или не наш PeerId на этом TCP)",
                                                    &qs[..8.min(qs.len())]
                                                );
                                            }
                                            if let Some((peer_id, message_id)) =
                                                outbound_group_mls.remove(&request_id)
                                            {
                                                let _ = event_tx
                                                    .send(NetworkEvent::MessageDelivered {
                                                        peer: peer_id,
                                                        message_id,
                                                    })
                                                    .await;
                                            }
                                            let _ = pending_queue_queries.remove(&request_id);
                                            if let Some((dest, queue_id)) =
                                                pending_queue_challenges.remove(&request_id)
                                            {
                                                // Нода вернула Ack на QueueChallengeRequest — очередь
                                                // на этой ноде отсутствует. Пересоздаём идемпотентно.
                                                let now_u = crate::offline_mail::prekey_unix_now();
                                                if let Some((for_peer, queue)) = owned_queues
                                                    .iter()
                                                    .chain(prev_queues.iter())
                                                    .find(|(_, q)| {
                                                        q.queue_id == queue_id && now_u < q.expiry
                                                    })
                                                {
                                                    if !pending_queue_creates
                                                        .values()
                                                        .any(|(p, _)| *p == *for_peer)
                                                    {
                                                        if let Some(sig) =
                                                            crate::queue_mail::sign_create(queue)
                                                        {
                                                            let rid = rr_send(
                                                                &mut swarm,
                                                                &dest,
                                                                V1Packet::CreateQueue {
                                                                    queue_id: queue.queue_id,
                                                                    owner_pk: queue
                                                                        .owner
                                                                        .public()
                                                                        .encode_protobuf(),
                                                                    write_token: queue.write_token,
                                                                    expiry: queue.expiry,
                                                                    sig,
                                                                },
                                                            );
                                                            pending_queue_creates
                                                                .insert(rid, (*for_peer, false));
                                                        }
                                                    }
                                                }
                                            }
                                            if let Some((for_peer, is_new)) =
                                                pending_queue_creates.remove(&request_id)
                                            {
                                                if is_new || !queue_ready.contains(&for_peer) {
                                                    queue_ready.insert(for_peer);
                                                    let record =
                                                        crate::queue_mail::ContactQueueRecord::assemble(
                                                            owned_queues.get(&for_peer),
                                                            prev_queues.get(&for_peer),
                                                            write_grants.get(&for_peer),
                                                        );
                                                    let _ = event_tx
                                                        .send(NetworkEvent::ContactQueueUpdated {
                                                            peer: for_peer,
                                                            record,
                                                        })
                                                        .await;
                                                    queue_offer_due()
                                                        .lock()
                                                        .expect("queue due")
                                                        .insert(for_peer);
                                                }
                                            }
                                            if hop_only {
                                                // Entry-hop принял ячейку. Это не Боб:
                                                // ✓ только по E2EE `delivered`, чанк — повтор.
                                                if let Some((_, tid, chunk_idx)) =
                                                    outbound_chunk_requests.remove(&request_id)
                                                {
                                                    if let Some(t) =
                                                        outgoing_transfers.get_mut(&tid)
                                                    {
                                                        t.next_chunk =
                                                            t.next_chunk.min(chunk_idx as usize);
                                                        t.chunk_inflight = false;
                                                        t.last_chunk_at = Instant::now();
                                                    }
                                                    debug!(
                                                        "VOID: onion hop Ack на чанк #{} — не FileComplete, повтор",
                                                        chunk_idx
                                                    );
                                                }
                                                if let Some((delivered_peer, message_id, _)) =
                                                    outbound_msg_requests.remove(&request_id)
                                                {
                                                    debug!(
                                                        "[{}] RR: onion hop Ack msg {} к {} — не ✓, ждём E2EE delivered",
                                                        now,
                                                        &message_id[..8.min(message_id.len())],
                                                        &delivered_peer.to_string()[..8.min(delivered_peer.to_string().len())]
                                                    );
                                                }
                                                let _ = outbound_delete_requests.remove(&request_id);
                                                mailbox_onion_forget_rr(&request_id);
                                                if outbound_mailbox_stores.remove(&request_id).is_some()
                                                {
                                                    debug!(
                                                        "[{}] onion hop Ack — не сдача офлайн-конверта",
                                                        now
                                                    );
                                                }
                                            } else if let Some(entry) =
                                                outbound_mailbox_stores.remove(&request_id)
                                            {
                                                let first = entry
                                                    .outer_ids
                                                    .first()
                                                    .map(|s| &s[..8.min(s.len())])
                                                    .unwrap_or("?");
                                                debug!(
                                                    "[{}] ✅ RR: OfflineMailboxStore Ack ({} шт., first {})",
                                                    now,
                                                    entry.outer_ids.len(),
                                                    first
<<<<<<< HEAD
                                                );
                                                for outer_id in entry.outer_ids {
                                                    let item_id = resolve_outer_item_id(&outer_id);
                                                    stored_mail_ids
                                                        .entry((entry.recipient, item_id))
                                                        .or_default()
                                                        .insert(entry.dest);
                                                    entry.handoff.note_store_ack(&outer_id);
                                                }
                                                pump_mailbox_stores(
                                                    &mut swarm,
                                                    &mut outbound_mailbox_stores,
                                                );
=======
                                                );
                                                for outer_id in entry.outer_ids {
                                                    let item_id = resolve_outer_item_id(&outer_id);
                                                    stored_mail_ids
                                                        .entry((entry.recipient, item_id))
                                                        .or_default()
                                                        .insert(entry.dest);
                                                    entry.handoff.note_store_ack(&outer_id);
                                                }
                                                pump_mailbox_stores(
                                                    &mut swarm,
                                                    &mut outbound_mailbox_stores,
                                                );
<<<<<<< HEAD
                                                let item_id = resolve_outer_item_id(&entry.outer_id);
                                                stored_mail_ids
                                                    .entry((entry.recipient, item_id))
                                                    .or_default()
                                                    .insert(entry.dest);
                                                entry.handoff.note_store_ack(&entry.outer_id);
                                                flush_pending_relay_for_peer(
                                                    &mut swarm,
                                                    &mut pending_relay,
                                                    &mut pending_relay_gates,
                                                    &mut outbound_mailbox_stores,
                                                    entry.dest,
                                                    &write_grants,
                                                );
=======
>>>>>>> master
>>>>>>> onion_fix
                                                // Ящик принял конверт — это НЕ доставка
                                                // собеседнику. ✓ только с live Encrypted Ack,
                                                // иначе pending_sends снимается, а пир online
                                                // так и не видит текст (файлы ящик не используют).
                                            } else if let Some((chunk_peer, tid, chunk_idx)) =
                                                outbound_chunk_requests.remove(&request_id)
                                            {
                                                let _ = chunk_idx;
                                                let mut done_xfer = None;
                                                if let Some(t) =
                                                    outgoing_transfers.get_mut(&tid)
                                                {
                                                    t.chunk_inflight = false;
                                                    t.last_chunk_at = Instant::now()
                                                        - file_transfer::DIRECT_CHUNK_DELAY;
                                                    if t.all_chunks_acked() {
                                                        done_xfer = Some((
                                                            t.filename.clone(),
                                                            t.kind,
                                                            t.total_chunks(),
                                                            t.is_relay,
                                                        ));
                                                    }
                                                }
                                                if let Some((fname, fkind, total, is_relay)) =
                                                    done_xfer
                                                {
                                                    debug!(
                                                        "📤 FILE[{}]: все {} чанк(ов) «{}» подтверждены E2EE{}.",
                                                        fkind.label(),
                                                        total,
                                                        fname,
                                                        if is_relay {
                                                            " (relay rate-limit)"
                                                        } else {
                                                            ""
                                                        }
                                                    );
                                                    let _ = event_tx
                                                        .send(NetworkEvent::FileComplete {
                                                            transfer_id: tid,
                                                            filename: fname,
                                                            saved_to: String::new(),
                                                            is_outgoing: true,
                                                            peer: chunk_peer,
                                                        })
                                                        .await;
                                                    outgoing_transfers.remove(&tid);
                                                }
                                            } else if let Some((delivered_peer, message_id, _)) =
                                                outbound_msg_requests.remove(&request_id)
                                            {
                                                msg_outfail_retries.remove(&message_id);
                                                session_unacked_retries.remove(&delivered_peer);
                                                last_peer_decrypted_at
                                                    .insert(delivered_peer, Instant::now());
                                                debug!(
                                                    "[{}] ✅ RR: Доставка подтверждена пиром {} msg {}",
                                                    now,
                                                    &delivered_peer.to_string()[..8],
                                                    &message_id[..8.min(message_id.len())]
                                                );
                                                let _ = event_tx
                                                    .send(NetworkEvent::MessageDelivered {
                                                        peer: delivered_peer,
                                                        message_id,
                                                    })
                                                    .await;
                                            } else if outbound_delete_requests.remove(&request_id).is_some()
                                            {
                                                debug!(
                                                    "[{}] ✅ RR: delete подтверждён пиром {}",
                                                    now,
                                                    &peer.to_string()[..8]
                                                );
                                            } else if let Some((recipient, _items, done)) =
                                                outbound_prekey_gets.remove(&request_id)
                                            {
                                                // PrekeyGet → Ack: на этой ноде нет sealable prekey.
                                                // Другой Get или ещё не закрытая DHT-половина могут ответить.
                                                let still_get = outbound_prekey_gets
                                                    .values()
                                                    .any(|(r, _, _)| *r == recipient);
                                                let still_kad = pending_kad_mail.values().any(|op| {
                                                    matches!(
                                                        op,
                                                        MailboxKadOp::BundleHalf { shared, .. }
                                                            if shared
                                                                .lock()
                                                                .unwrap_or_else(|e| e.into_inner())
                                                                .recipient
                                                                == recipient
                                                    )
                                                });
                                                if !still_get && !still_kad {
                                                    signal_publish_done(&done, false);
                                                }
                                                debug!(
                                                    "[{}] prekey miss on bootstrap for {}",
                                                    now,
                                                    &recipient.to_string()
                                                        [..16.min(recipient.to_string().len())]
                                                );
                                            } else if let Some((boot, _expected_pk)) =
                                                outbound_prekey_self_checks.remove(&request_id)
                                            {
                                                let boot_s = boot.to_string();
                                                let boot_s = &boot_s[..16.min(boot_s.len())];
                                                warn!(
                                                    "VOID: self prekey check MISS on {} (node returned Ack)",
                                                    boot_s
                                                );
                                                let _ = event_tx
                                                    .send(NetworkEvent::Status(format!(
                                                        "❌ Нода {} не отдаёт ваш prekey — офлайн-письма не уйдут",
                                                        boot_s
                                                    )))
                                                    .await;
                                            }
                                        }
                                        V1Packet::PrekeyOffer {
                                            peer_id,
                                            public_key,
                                            not_after,
                                            sig,
                                            opk,
                                            kem_ek,
                                        } => {
                                            // Само-проверка опубликованного prekey: нода
                                            // должна отдать наш опубликованный SPK (не static X25519).
                                            if let Some((boot, expected_pk)) =
                                                outbound_prekey_self_checks.remove(&request_id)
                                            {
                                                let boot_s = boot.to_string();
                                                let boot_s =
                                                    &boot_s[..16.min(boot_s.len())];
                                                let mine = peer_id
                                                    .parse::<PeerId>()
                                                    .ok()
                                                    == Some(local_peer_id)
                                                    && public_key == expected_pk;
                                                if mine {
                                                    if prekey_self_check_reported != Some(true) {
                                                        prekey_self_check_reported = Some(true);
                                                        let _ = event_tx
                                                            .send(NetworkEvent::Status(
                                                                format!(
                                                                    "✅ Prekey на ноде {} — читается (opk: {}, kem: {})",
                                                                    boot_s,
                                                                    if opk.is_some() { "есть" } else { "нет" },
                                                                    if kem_ek.is_empty() { "нет" } else { "есть" }
                                                                ),
                                                            ))
                                                            .await;
                                                    }
                                                    debug!(
                                                        "VOID: self prekey check OK on {}",
                                                        boot_s
                                                    );
                                                } else {
                                                    warn!(
                                                        "VOID: self prekey check FAILED on {} (peer_id={}, pk_match={})",
                                                        boot_s,
                                                        peer_id,
                                                        public_key == expected_pk
                                                    );
                                                    let _ = event_tx
                                                        .send(NetworkEvent::Status(format!(
                                                            "❌ Нода {} не отдаёт ваш prekey — офлайн-письма не уйдут",
                                                            boot_s
                                                        )))
                                                        .await;
                                                }
                                                continue;
                                            }
                                            if let Some((recipient, items, done)) =
                                                outbound_prekey_gets.remove(&request_id)
                                            {
                                                let now_pk = crate::offline_mail::prekey_unix_now();
                                                let verified = peer_id
                                                    .parse::<PeerId>()
                                                    .ok()
                                                    .filter(|p| *p == recipient)
                                                    .and_then(|id| {
                                                        let spk = if kem_ek.len() == void_session::kem::EK_LEN {
                                                            let mut ek = [0u8; void_session::kem::EK_LEN];
                                                            ek.copy_from_slice(&kem_ek);
                                                            SignedPrekey {
                                                                pk: public_key,
                                                                not_after,
                                                                kem_ek: ek,
                                                            }
                                                        } else {
                                                            SignedPrekey::x25519(public_key, not_after)
                                                        };
                                                        let spk_ok = verify_prekey_offer(
                                                            &id,
                                                            &public_key,
                                                            not_after,
                                                            &sig,
                                                            &kem_ek,
                                                        ) && crate::offline_mail::prekey_is_sealable(
                                                            spk,
                                                            now_pk,
                                                        );
                                                        let opk = opk.clone().filter(|o| {
                                                            verify_opk(&id, &o.id, &o.pk, &o.sig)
                                                        });
                                                        seal_material(spk_ok.then_some(spk), opk.as_ref(), now_pk)
                                                    });
                                                let spk_ok = verify_prekey_offer(
                                                    &recipient,
                                                    &public_key,
                                                    not_after,
                                                    &sig,
                                                    &kem_ek,
                                                ) && crate::offline_mail::prekey_is_sealable(
                                                    if kem_ek.len() == void_session::kem::EK_LEN {
                                                        let mut ek = [0u8; void_session::kem::EK_LEN];
                                                        ek.copy_from_slice(&kem_ek);
                                                        SignedPrekey {
                                                            pk: public_key,
                                                            not_after,
                                                            kem_ek: ek,
                                                        }
                                                    } else {
                                                        SignedPrekey::x25519(public_key, not_after)
                                                    },
                                                    crate::offline_mail::prekey_unix_now(),
                                                );
                                                if let Some(material) = verified {
                                                    if opk_sealed.contains(&recipient) {
                                                        // Нода уже выдала ключ другому запросу этого же письма.
                                                    } else {
                                                    seal_prekeys.insert(recipient, public_key);
                                                    outbound_prekey_gets
                                                        .retain(|_, (r, _, _)| *r != recipient);
                                                    opk_sealed.insert(recipient);
                                                    let ok = seal_and_publish_offline_batch(
                                                        &mut swarm,
                                                        &local_key,
                                                        &mut peer_prekeys,
                                                        &mut relay_mail_store,
                                                        &bootstrap_peer_ids,
                                                        &void_bootstraps,
                                                        local_peer_id,
                                                        &my_public_key_bytes,
                                                        &mut pending_relay,
                                                        &mut pending_relay_gates,
                                                        &mut outbound_mailbox_stores,
                                                        &mut pending_kad_mail,
                                                        &write_grants,
                                                        &stored_mail_ids,
                                                        recipient,
                                                        material.spk,
                                                        material.opk_id,
                                                        material.opk_pk,
                                                        &material.kem_ek,
                                                        items,
                                                        done,
                                                    );
                                                    if ok {
                                                        let _ = event_tx
                                                            .send(NetworkEvent::Status(
                                                                "📤 Офлайн → bootstrap".into(),
                                                            ))
                                                            .await;
                                                    }
                                                    }
                                                } else if spk_ok && !opk_sealed.contains(&recipient)
                                                {
                                                    outbound_prekey_gets
                                                        .retain(|_, (r, _, _)| *r != recipient);
                                                    opk_sealed.insert(recipient);
                                                    let _ = seal_and_publish_offline_batch(
                                                        &mut swarm,
                                                        &local_key,
                                                        &mut peer_prekeys,
                                                        &mut relay_mail_store,
                                                        &bootstrap_peer_ids,
                                                        &void_bootstraps,
                                                        local_peer_id,
                                                        &my_public_key_bytes,
                                                        &mut pending_relay,
                                                        &mut pending_relay_gates,
                                                        &mut outbound_mailbox_stores,
                                                        &mut pending_kad_mail,
                                                        &write_grants,
                                                        &stored_mail_ids,
                                                        recipient,
                                                        public_key,
                                                        [0u8; 16],
                                                        [0u8; 32],
                                                        &kem_ek,
                                                        items,
                                                        done,
                                                    );
                                                } else {
                                                    signal_publish_done(&done, false);
                                                    debug!(
                                                        "VOID: нет ключа для офлайн-письма {}",
                                                        &recipient.to_string()
                                                            [..8.min(recipient.to_string().len())]
                                                    );
                                                }
                                            } else {
                                                // PrekeyOffer без нашего PrekeyGet — не доверяем.
                                                debug!(
                                                    "VOID: непрошеный PrekeyOffer от {} — игнор",
                                                    &peer.to_string()[..8.min(peer.to_string().len())]
                                                );
                                            }
                                        }
                                        V1Packet::OfflineMailboxDeliver { envelopes } => {
                                            let _ =
                                                pending_direct_mailbox_queries.remove(&request_id);
                                            debug!(
                                                "[{}] 📬 OfflineMailboxDeliver от {}: {} конверт(ов)",
                                                now,
                                                &peer.to_string()[..8.min(peer.to_string().len())],
                                                envelopes.len()
                                            );
                                            if !envelopes.is_empty() {
                                                let _ = event_tx
                                                    .send(NetworkEvent::OfflineMailbox(envelopes))
                                                    .await;
                                                // Остаток ящика — следующим тиком, не сразу.
                                                // Мгновенный Query + copy_batch на ноде = tight
                                                // loop, yamux saturates, Hop не проходит.
                                                fetch_mailbox_after = Some(
                                                    Instant::now() + Duration::from_millis(500),
                                                );
                                            }
                                        }
                                        V1Packet::Hello {
                                            public_key,
                                            ephemeral_key,
                                            transport_sig,
                                            transport_pubkey_pb,
                                            caps,
                                            ts,
                                            nonce,
                                            kem_ek,
                                            kem_ct,
                                            pq_sig,
                                        } => {
                                            // Encrypted got Hello instead of Ack: peer has no
                                            // matching session. That Hello's ephem is disposable —
                                            // do NOT derive keys from it. Requeue + real Hello.
                                            if let Some((retry_peer, retry_id, json)) =
                                                outbound_msg_requests.remove(&request_id)
                                            {
                                                debug!(
                                                    "[{}] ↻ RR: {} ответил Hello вместо Ack (msg {}) — реqueue{}",
                                                    now,
                                                    &peer.to_string()[..8],
                                                    &retry_id[..8.min(retry_id.len())],
                                                    if e2ee_session_is_fresh(
                                                        &session_established_at,
                                                        retry_peer,
                                                    ) {
                                                        " (сессия свежая — не сбрасываю)"
                                                    } else {
                                                        " + Handshake"
                                                    }
                                                );
                                                let _ = retry_id;
                                                requeue_pending_chat_json(
                                                    &mut pending_messages,
                                                    retry_peer,
                                                    json,
                                                );
                                                if e2ee_session_is_fresh(
                                                    &session_established_at,
                                                    retry_peer,
                                                ) || ts == 0
                                                {
                                                    // Responder уже ответил Hello; наш Encrypted
                                                    // просто пришёл раньше. Сброс сессии ломает
                                                    // ratchet, который initiator как раз создаёт.
                                                    // Hello без ts (старый клиент) живую сессию не сбрасывает.
                                                } else {
                                                    drop_e2ee_session(
                                                        &mut sessions,
                                                        &mut session_established_at,
                                                        retry_peer,
                                                    );
                                                    pending_handshakes.remove(&retry_peer);
                                                    handshake_started.remove(&retry_peer);
                                                    let _ = event_tx
                                                        .send(NetworkEvent::MessageAwaitingSession(
                                                            retry_peer,
                                                        ))
                                                        .await;
                                                    if swarm.is_connected(&retry_peer) {
                                                        let now_hs = chrono::Local::now()
                                                            .format("%H:%M:%S")
                                                            .to_string();
                                                        let _ = ensure_e2ee_handshake_started(
                                                            &mut swarm,
                                                            &local_key,
                                                            local_peer_id,
                                                            my_public_key,
                                                            retry_peer,
                                                            &sessions,
                                                            &mut pending_handshakes,
                                                            &mut handshake_started,
                                                            &now_hs,
                                                            true,
                                                        )
                                                        .await;
                                                    }
                                                }
                                            } else if let Some((chunk_peer, tid, chunk_idx)) =
                                                outbound_chunk_requests.remove(&request_id)
                                            {
                                                // Чанк файла получил Hello вместо Ack — сессия
                                                // рассинхронизирована. Раньше next_chunk уже
                                                // сдвигался и transfer мог быть удалён → файл
                                                // «принимали», но байты не доходили.
                                                if let Some(t) =
                                                    outgoing_transfers.get_mut(&tid)
                                                {
                                                    t.next_chunk =
                                                        t.next_chunk.min(chunk_idx as usize);
                                                    t.chunk_inflight = false;
                                                    t.last_chunk_at = Instant::now();
                                                }
                                                crate::voice::voice_log(&format!(
                                                    "chunk Hello instead of Ack {} #{chunk_idx} — rewind + handshake",
                                                    transfer_id_to_hex(&tid)
                                                ));
                                                debug!(
                                                    "[{}] ↻ FILE: {} ответил Hello на чанк {} — rewind + Handshake",
                                                    now,
                                                    &chunk_peer.to_string()[..8],
                                                    chunk_idx
                                                );
                                                if !e2ee_session_is_fresh(
                                                    &session_established_at,
                                                    chunk_peer,
                                                ) && ts != 0
                                                {
                                                    drop_e2ee_session(
                                                        &mut sessions,
                                                        &mut session_established_at,
                                                        chunk_peer,
                                                    );
                                                    pending_handshakes.remove(&chunk_peer);
                                                    handshake_started.remove(&chunk_peer);
                                                    if swarm.is_connected(&chunk_peer) {
                                                        let now_hs = chrono::Local::now()
                                                            .format("%H:%M:%S")
                                                            .to_string();
                                                        let _ = ensure_e2ee_handshake_started(
                                                            &mut swarm,
                                                            &local_key,
                                                            local_peer_id,
                                                            my_public_key,
                                                            chunk_peer,
                                                            &sessions,
                                                            &mut pending_handshakes,
                                                            &mut handshake_started,
                                                            &now_hs,
                                                            true,
                                                        )
                                                        .await;
                                                    }
                                                }
                                            } else if peer != local_peer_id {
                                                let hello_bind = verify_hello_transport_binding(
                                                    peer,
                                                    local_peer_id,
                                                    &public_key,
                                                    &ephemeral_key,
                                                    transport_sig.as_slice(),
                                                    transport_pubkey_pb.as_slice(),
                                                    ts,
                                                    &nonce,
                                                    caps,
                                                );
                                                if hello_bind.is_none_or(|b| {
                                                    !crate::protocol::hello_bind_ok(b, caps, false)
                                                }) {
                                                    debug!(
                                                        "[{}] ❌ E2EE: Hello (ответ) от {} без bind v3 и AAD — игнор.",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                } else if ts == 0 && sessions.contains_key(&peer) {
                                                    debug!(
                                                        "[{}] E2EE: ответ Hello без ts от {} — живую сессию не сбрасываю",
                                                        now,
                                                        &peer.to_string()[..8]
                                                    );
                                                } else {
                                                let is_initiator = local_peer_id < peer;
                                                // Сессию из ответа Hello строим только если
                                                // наш исходящий Hello ещё жив. Иначе это
                                                // disposable Hello (нет сессии у пира) —
                                                // сброс уже рабочей сессии убивает чат.
                                                if let Some((local_ephem_secret, kem_dk)) =
                                                    pending_handshakes.remove(&peer)
                                                {
                                                    handshake_started.remove(&peer);
                                                    drop_e2ee_session(
                                                        &mut sessions,
                                                        &mut session_established_at,
                                                        peer,
                                                    );
                                                    let remote_static_pub =
                                                        crypto::PublicKey::from(public_key);
                                                    remember_peer_prekey(
                                                        &mut peer_prekeys,
                                                        &event_tx,
                                                        peer,
                                                        public_key,
                                                    )
                                                    .await;
                                                    let remote_ephem_pub =
                                                        crypto::PublicKey::from(ephemeral_key);
                                                    let Some(mut session) = initiator_session(
                                                        &local_static,
                                                        &remote_static_pub,
                                                        local_ephem_secret,
                                                        &remote_ephem_pub,
                                                        &kem_dk,
                                                        caps,
                                                        &kem_ek,
                                                        &kem_ct,
                                                        &pq_sig,
                                                        peer,
                                                        local_peer_id,
                                                        &public_key,
                                                        &ephemeral_key,
                                                        ts,
                                                        &nonce,
                                                        &transport_pubkey_pb,
                                                    ) else {
                                                        debug!(
                                                            "[{}] ❌ E2EE: Hello (ответ) от {} без PQ — сессию не открываю",
                                                            now,
                                                            &peer.to_string()[..8]
                                                        );
                                                        continue;
                                                    };
                                                    session.bind_peers(
                                                        &local_peer_id.to_bytes(),
                                                        &peer.to_bytes(),
                                                    );
                                                    session.enable_header_aad();
                                                    put_e2ee_session(
                                                        &mut sessions,
                                                        &mut session_established_at,
                                                        peer,
                                                        session,
                                                    );
                                                    session_unacked_retries.remove(&peer);
                                                    if ts > 0 {
                                                        last_hello_ts.insert(peer, ts);
                                                    }
                                                    debug!(
                                                        "[{}] 🤝 E2EE: Сессия (ответ Hello) создана с {}{}",
                                                        now,
                                                        &peer.to_string()[..8],
                                                        if is_initiator { " [initiator по ID]" } else { "" }
                                                    );
                                                    if !bootstrap_peer_ids.contains(&peer)
                                                        && swarm.is_connected(&peer)
                                                    {
                                                        send_dial_back_hint(
                                                            &mut swarm,
                                                            peer,
                                                            local_peer_id,
                                                            &void_bootstraps,
                                                            &local_listen_addrs,
                                                        );
                                                    }
                                                    flush_pending_encrypted_messages(
                                                        &mut swarm,
                                                        &mut sessions,
                                                        &mut outbound_msg_requests,
                                                        &mut outbound_delete_requests,
                                                        &event_tx,
                                                        peer,
                                                        &mut pending_messages,
                                                        &now,
                                                    )
                                                    .await;
                                                    flush_pending_read_receipts(
                                                        &mut swarm,
                                                        &mut sessions,
                                                        &mut outbound_msg_requests,
                                                        &mut outbound_delete_requests,
                                                        &event_tx,
                                                        peer,
                                                        &mut pending_read_receipts,
                                                        &now,
                                                    )
                                                    .await;
                                                    flush_pending_voice_transfers(
                                                        &mut swarm,
                                                        &mut sessions,
                                                        &mut outgoing_transfers,
                                                        &relay_peers,
                                                        &event_tx,
                                                        peer,
                                                        &mut pending_voice_transfers,
                                                    )
                                                    .await;
                                                    flush_pending_named_files(
                                                        &mut swarm,
                                                        &mut sessions,
                                                        &mut outgoing_transfers,
                                                        &relay_peers,
                                                        &event_tx,
                                                        peer,
                                                        &mut pending_named_files,
                                                        &file_cache_key,
                                                    )
                                                    .await;
                                                }
                                                }
                                            }
                                        }
                                        V1Packet::Encrypted { header, ciphertext } => {
                                            if let Some(session) = sessions.get_mut(&peer) {
                                                if let Ok(plaintext) = session.decrypt_payload(&header, &ciphertext)
                                                {
                                                    if let Some(ctrl) =
                                                        file_transfer::try_decode_e2ee_file_ctrl(&plaintext)
                                                    {
                                                        match ctrl {
                                                            file_transfer::FilePacket::Accept {
                                                                transfer_id,
                                                            } => {
                                                                if let Some(t) = outgoing_transfers
                                                                    .get_mut(&transfer_id)
                                                                {
                                                                    t.accepted = true;
                                                                    t.chunk_inflight = false;
                                                                    t.last_chunk_at = Instant::now()
                                                                        - file_transfer::DIRECT_CHUNK_DELAY;
                                                                }
                                                            }
                                                            file_transfer::FilePacket::Reject {
                                                                transfer_id,
                                                                reason,
                                                            } => {
                                                                outgoing_transfers.remove(&transfer_id);
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::FileError {
                                                                        transfer_id,
                                                                        reason: format!(
                                                                            "Отклонено: {}",
                                                                            reason
                                                                        ),
                                                                    })
                                                                    .await;
                                                            }
                                                            file_transfer::FilePacket::Cancel {
                                                                transfer_id,
                                                            } => {
                                                                incoming_transfers.remove(&transfer_id);
                                                                outgoing_transfers.remove(&transfer_id);
                                                            }
                                                            file_transfer::FilePacket::Request {
                                                                transfer_id,
                                                            } => {
                                                                let _ = event_tx
                                                                    .send(
                                                                        NetworkEvent::FileResendRequest {
                                                                            from: peer,
                                                                            transfer_id,
                                                                        },
                                                                    )
                                                                    .await;
                                                            }
                                                            _ => {}
                                                        }
                                                    } else if let Some((tid, idx, pdata)) =
                                                        file_transfer::try_decode_e2ee_file_chunk_frame(
                                                            &plaintext,
                                                        )
                                                    {
                                                        let voice_outcome = apply_incoming_file_chunk(
                                                            tid,
                                                            idx,
                                                            pdata,
                                                            peer,
                                                            &now,
                                                            &mut incoming_transfers,
                                                            &event_tx,
                                                            &file_cache_key,
                                                        )
                                                        .await;
                                                        if let Some((vtid, vok)) = voice_outcome {
                                                            if let Some(ack_json) =
                                                                build_voice_ack_json(&transfer_id_to_hex(&vtid), vok)
                                                            {
                                                                let _ = send_encrypted_chat_payload(
                                                                    &mut swarm,
                                                                    &mut sessions,
                                                                    &mut outbound_msg_requests,
                                                                    &mut outbound_delete_requests,
                                                                    &event_tx,
                                                                    peer,
                                                                    ack_json,
                                                                    None,
                                                                    &now,
                                                                )
                                                                .await;
                                                            }
                                                        }
                                                    } else if let Some(frame) =
                                                        parse_decrypted_chat_frame(&plaintext)
                                                    {
                                                        match frame {
                                                            DecryptedChatFrame::Message(msg) => {
                                                                let delivered_id = msg.id.clone();
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::ChatMessage(msg))
                                                                    .await;
                                                                send_e2ee_delivered_receipt(
                                                                    &mut swarm,
                                                                    &mut sessions,
                                                                    &mut outbound_msg_requests,
                                                                    &mut outbound_delete_requests,
                                                                    &event_tx,
                                                                    peer,
                                                                    &delivered_id,
                                                                    &now,
                                                                )
                                                                .await;
                                                            }
                                                            DecryptedChatFrame::QueueGrant {
                                                                queue_id,
                                                                write_token,
                                                                expiry,
                                                            } => {
                                                                queue_store_clear_for_queue(queue_id);
                                                                write_grants.insert(
                                                                    peer,
                                                                    crate::queue_mail::QueueGrant {
                                                                        queue_id,
                                                                        write_token,
                                                                        expiry,
                                                                    },
                                                                );
                                                                let record = crate::queue_mail::ContactQueueRecord::assemble(
                                                                    owned_queues.get(&peer),
                                                                    prev_queues.get(&peer),
                                                                    write_grants.get(&peer),
                                                                );
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::ContactQueueUpdated {
                                                                        peer,
                                                                        record,
                                                                    })
                                                                    .await;
                                                            }
                                                            DecryptedChatFrame::Delivered {
                                                                message_ids,
                                                            } => {
                                                                outbound_msg_requests.retain(|_, (p, id, _)| {
                                                                    !(*p == peer && message_ids.contains(id))
                                                                });
                                                                for message_id in message_ids {
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::MessageDelivered {
                                                                            peer,
                                                                            message_id,
                                                                        })
                                                                        .await;
                                                                }
                                                            }
                                                            DecryptedChatFrame::VoiceAck {
                                                                transfer_id,
                                                                ok,
                                                            } => {
                                                                if let Some(tid) =
                                                                    transfer_id_from_hex(&transfer_id)
                                                                {
                                                                    let _ = event_tx
                                                                        .send(NetworkEvent::VoiceAck {
                                                                            peer,
                                                                            transfer_id: tid,
                                                                            ok,
                                                                        })
                                                                        .await;
                                                                }
                                                            }
                                                            DecryptedChatFrame::DeleteAck => {}
                                                            DecryptedChatFrame::Delete { .. } => {}
                                                            DecryptedChatFrame::Read {
                                                                message_ids,
                                                            } => {
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::MessageRead {
                                                                        peer,
                                                                        message_ids,
                                                                    })
                                                                    .await;
                                                            }
                                                            DecryptedChatFrame::GroupSync {
                                                                group_id,
                                                                group_name,
                                                                creator_id,
                                                                members,
                                                                version,
                                                                sig,
                                                                creator_pubkey_pb,
                                                                mls,
                                                            } => {
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::GroupSync {
                                                                        from: peer,
                                                                        group_id,
                                                                        group_name,
                                                                        creator_id,
                                                                        members,
                                                                        version,
                                                                        sig,
                                                                        creator_pubkey_pb,
                                                                        mls,
                                                                    })
                                                                    .await;
                                                            }
                                                            DecryptedChatFrame::GroupLeave {
                                                                group_id,
                                                                peer_id,
                                                            } => {
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::GroupLeave {
                                                                        from: peer,
                                                                        group_id,
                                                                        peer_id,
                                                                    })
                                                                    .await;
                                                            }
                                                            DecryptedChatFrame::GroupDelete {
                                                                group_id,
                                                            } => {
                                                                let _ = event_tx
                                                                    .send(NetworkEvent::GroupDelete {
                                                                        from: peer,
                                                                        group_id,
                                                                    })
                                                                    .await;
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        V1Packet::MailboxChallenge { nonce, ts } => {
                                            if mailbox_challenge {
                                                if let Some(sig) = sign_mailbox_query(
                                                    &local_key,
                                                    &local_peer_id,
                                                    ts,
                                                    &nonce,
                                                ) {
                                                    let packet = V1Packet::OfflineMailboxQuery {
                                                        recipient: local_peer_id.to_string(),
                                                        ts,
                                                        nonce,
                                                        sig,
                                                    };
                                                    rr_send(&mut swarm, &peer, packet);
                                                }
                                            }
                                        }
                                        V1Packet::BootstrapGossip { .. } => {}
                                        V1Packet::DialBack { .. } => {}
                                        V1Packet::MailboxChallengeRequest { .. }
                                        | V1Packet::OfflineMailboxStore { .. }
                                        | V1Packet::OfflineMailboxQuery { .. }
                                        | V1Packet::PrekeyPut { .. }
                                        | V1Packet::PrekeyGet { .. }
                                        | V1Packet::CreateQueue { .. }
                                        | V1Packet::QueueStore { .. }
                                        | V1Packet::QueueChallengeRequest { .. }
                                        | V1Packet::QueueQuery { .. } => {}
                                        V1Packet::GroupMls { .. } | V1Packet::MlsKeyPackage { .. } => {}
                                        V1Packet::Onion { .. }
                                        | V1Packet::Onion2 { .. }
                                        | V1Packet::OnionDrop { .. }
                                        | V1Packet::OnionDeliver { .. } => {}
                                    }
                                }
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::RequestResponse(libp2p::request_response::Event::OutboundFailure { peer, request_id, error, .. })) => {
                            // Чанк файла/голосового не долетел (таймаут, обрыв связи и т.п.) —
                            // без этого он считался «отправленным» навсегда, и получатель
                            // никогда не собирал файл целиком. Перематываем next_chunk назад,
                            // чтобы chunk_tick повторил отправку именно этого чанка.
                            let onion_hit = mailbox_onion_take_rr(&request_id);
                            let mut onion_control = false;
                            let mail_store = outbound_mailbox_stores.remove(&request_id).or_else(|| {
                                match onion_hit {
                                    Some(MailboxOnionWait::Store {
                                        handoff,
                                        message_id,
                                        dest,
                                        recipient,
                                        env,
                                    }) => {
                                        if !matches!(
                                            error,
                                            libp2p::request_response::OutboundFailure::UnsupportedProtocols
                                        ) {
                                            pending_relay.enqueue(dest, recipient, vec![env]);
                                            if let Some(ref h) = handoff {
                                                pending_relay_gates.insert((dest, recipient), h.clone());
                                            }
                                        }
                                        handoff.map(|handoff| MailboxStoreEntry {
                                            handoff,
<<<<<<< HEAD
=======
<<<<<<< HEAD
                                            recipient,
                                            outer_id: message_id,
                                            dest,
=======
>>>>>>> onion_fix
                                            recipient: local_peer_id,
                                            outer_ids: vec![message_id],
                                            dest: peer,
>>>>>>> master
                                            queue_fallback: None,
                                        })
                                    }
                                    Some(_) => {
                                        onion_control = true;
                                        None
                                    }
                                    None => None,
                                }
                            });
                            let _ = outbound_prekey_gets.remove(&request_id);
                            let _ = pending_queue_challenges.remove(&request_id);
                            let _ = pending_queue_queries.remove(&request_id);
                            if let Some((for_peer, is_new)) =
                                pending_queue_creates.remove(&request_id)
                            {
                                if is_new && !queue_ready.contains(&for_peer) {
                                    owned_queues.remove(&for_peer);
                                    queue_offer_due()
                                        .lock()
                                        .expect("queue due")
                                        .insert(for_peer);
                                }
                            }
                            // PrekeyPut не дошёл / нода не ответила: без этого
                            // публикация ключа считалась успешной при любом исходе.
                            if let Some((boot, _)) = outbound_prekey_puts.remove(&request_id) {
                                let boot_s = boot.to_string();
                                let boot_s = &boot_s[..16.min(boot_s.len())];
                                warn!(
                                    "VOID: PrekeyPut не доставлен на ноду {}: {:?}",
                                    boot_s, error
                                );
                                let _ = event_tx
                                    .send(NetworkEvent::Status(format!(
                                        "❌ Prekey не доставлен на ноду {} — офлайн-письма не запечатаются",
                                        boot_s
                                    )))
                                    .await;
                            }
                            if let Some((boot, _)) = outbound_prekey_self_checks.remove(&request_id) {
                                let boot_s = boot.to_string();
                                let boot_s = &boot_s[..16.min(boot_s.len())];
                                warn!(
                                    "VOID: само-проверка prekey не удалась на ноде {}: {:?}",
                                    boot_s, error
                                );
                                let _ = event_tx
                                    .send(NetworkEvent::Status(format!(
                                        "⚠️ Нода {} не ответила на проверку prekey ({:?})",
                                        boot_s, error
                                    )))
                                    .await;
                            }
                            let _ = pending_mailbox_challenges.remove(&request_id);
                            if let Some(q_peer) =
                                pending_direct_mailbox_queries.remove(&request_id)
                            {
                                let qs = q_peer.to_string();
                                warn!(
                                    "[mailbox] ❌ OfflineMailboxQuery к {} не дошёл: {:?}",
                                    &qs[..8.min(qs.len())],
                                    error
                                );
                                if bootstrap_peer_ids.contains(&q_peer)
                                    && matches!(
                                        error,
                                        libp2p::request_response::OutboundFailure::Timeout
                                    )
                                {
                                    let streak = bootstrap_rr_timeout_streak
                                        .entry(q_peer)
                                        .and_modify(|n| *n = n.saturating_add(1))
                                        .or_insert(1);
                                    if *streak >= 3 {
                                        warn!(
                                            "VOID: bootstrap {} дал {} подряд RR Timeout — рвём zombie TCP и переподключаемся",
                                            &qs[..12.min(qs.len())],
                                            *streak
                                        );
                                        bootstrap_rr_timeout_streak.remove(&q_peer);
                                        peer_ping_fail_streak.remove(&q_peer);
                                        let _ = swarm.disconnect_peer_id(q_peer);
                                    }
                                }
                            }
                            let _ = onion_take_outbound(&request_id);
                            let was_chunk = outbound_chunk_requests.remove(&request_id);
                            if let Some((_, tid, chunk_idx)) = was_chunk {
                                if let Some(t) = outgoing_transfers.get_mut(&tid) {
                                    t.next_chunk = t.next_chunk.min(chunk_idx as usize);
                                    t.chunk_inflight = false;
                                    // Throttle retry to the normal per-chunk cadence, чтобы
                                    // мёртвый пир не вызвал шторм повторов каждые 20мс.
                                    t.last_chunk_at = Instant::now();
                                }
                                crate::voice::voice_log(&format!(
                                    "chunk send fail {} #{chunk_idx} ({error:?}) — retry",
                                    transfer_id_to_hex(&tid)
                                ));
                            }
                            let was_msg = outbound_msg_requests.remove(&request_id);
                            let had_msg = was_msg.is_some();
                            let was_delete = outbound_delete_requests.remove(&request_id).is_some();
                            if let Some((msg_peer, mid, json)) = was_msg {
                                let has_session = sessions.contains_key(&msg_peer);
                                let live = swarm.is_connected(&msg_peer);
                                let failed_on_onion_hop = peer != msg_peer;
                                if msg_outfail_retries.len() >= 1024 {
                                    msg_outfail_retries.clear();
                                }
                                let retry_count = {
                                    let e = msg_outfail_retries.entry(mid.clone()).or_insert(0);
                                    *e = e.saturating_add(1);
                                    *e
                                };
                                if has_session && live && !failed_on_onion_hop && retry_count <= 1 {
                                    // Однократный повтор по прямому соединению при живой E2EE.
                                    // При сбое на onion-hop или повторном сбое НЕ крутим бесконечный
                                    // цикл (иначе сжигаются ключи ratchet и забивается нода).
                                    debug!(
                                        "↻ RR OutFailure msg {} к {} при живой E2EE — разовый resend",
                                        &mid[..8.min(mid.len())],
                                        &msg_peer.to_string()[..8]
                                    );
                                    let now_rs =
                                        chrono::Local::now().format("%H:%M:%S").to_string();
                                    let _ = send_encrypted_chat_payload(
                                        &mut swarm,
                                        &mut sessions,
                                        &mut outbound_msg_requests,
                                        &mut outbound_delete_requests,
                                        &event_tx,
                                        msg_peer,
                                        json,
                                        None,
                                        &now_rs,
                                    )
                                    .await;
                                } else {
                                    debug!(
                                        "⏸ RR OutFailure msg {} к {} (via {}, retry #{}) — в pending_messages",
                                        &mid[..8.min(mid.len())],
                                        &msg_peer.to_string()[..8],
                                        &peer.to_string()[..8],
                                        retry_count
                                    );
                                    requeue_pending_chat_json(
                                        &mut pending_messages,
                                        msg_peer,
                                        json,
                                    );
                                    let _ = event_tx
                                        .send(NetworkEvent::MessageAwaitingSession(msg_peer))
                                        .await;
                                    if live && !has_session {
                                        let now_hs =
                                            chrono::Local::now().format("%H:%M:%S").to_string();
                                        let _ = ensure_e2ee_handshake_started(
                                            &mut swarm,
                                            &local_key,
                                            local_peer_id,
                                            my_public_key,
                                            msg_peer,
                                            &sessions,
                                            &mut pending_handshakes,
                                            &mut handshake_started,
                                            &now_hs,
                                            true,
                                        )
                                        .await;
                                    }
                                }
                            }
                            // Неотслеживаемый запрос — это Hello-handshake; сбрасываем, чтобы
                            // повторная отправка не считала хендшейк «уже в полёте».
                            if !had_msg && !was_delete && was_chunk.is_none() {
                                pending_handshakes.remove(&peer);
                                handshake_started.remove(&peer);
                                let still_connected = swarm.is_connected(&peer);
                                let has_buf = pending_messages
                                    .get(&peer)
                                    .is_some_and(|q| !q.is_empty());
                                if still_connected && has_buf {
                                    // Живое соединение: не уводим в offline — повторяем Hello.
                                    let now_hs =
                                        chrono::Local::now().format("%H:%M:%S").to_string();
                                    let _ = ensure_e2ee_handshake_started(
                                        &mut swarm,
                                        &local_key,
                                        local_peer_id,
                                        my_public_key,
                                        peer,
                                        &sessions,
                                        &mut pending_handshakes,
                                        &mut handshake_started,
                                        &now_hs,
                                        true,
                                    )
                                    .await;
                                } else if has_buf && !still_connected {
                                    let _ = event_tx.send(NetworkEvent::SendFailedDial(peer)).await;
                                }
                            }
                            // Дедуп: если тому же пиру прилетел такой же fail
                            // меньше секунды назад — это Hello+packet пара,
                            // логировать оба смысла нет.
                            let now_inst = Instant::now();
                            let is_dup = last_rr_outfail
                                .get(&peer)
                                .map(|t| now_inst.duration_since(*t) < Duration::from_secs(1))
                                .unwrap_or(false);
                            last_rr_outfail.insert(peer, now_inst);
                            if !is_dup {
                                debug!("⚠️ [RR] OutFailure пиру {}: {:?}", peer, error);
                            }
                            // OfflineMailboxStore fail: settle handoff, don't strip contacts / disconnect bootstrap as "zombie".
                            if let Some(entry) = mail_store {
                                let handoff = entry.handoff;
                                match &error {
                                    libp2p::request_response::OutboundFailure::UnsupportedProtocols => {
                                        handoff.note_fail();
                                        if bootstrap_peer_ids.contains(&peer) {
                                            let _ = event_tx
                                                .send(NetworkEvent::Status(
                                                    "❌ Bootstrap-нода без /void/chat — ОБНОВИТЕ void-bootstrap-node".into(),
                                                ))
                                                .await;
                                        }
                                    }
                                    _ => {
                                        let still = outbound_mailbox_stores
                                            .values()
                                            .any(|e| Arc::ptr_eq(&e.handoff, &handoff))
                                            || pending_store_has_handoff(&handoff)
                                            || pending_relay_gates
                                                .values()
                                                .any(|g| Arc::ptr_eq(g, &handoff))
                                            || mailbox_onion_has_handoff(&handoff);
                                        if !still {
                                            handoff.note_fail();
                                        }
                                    }
                                }
                                pump_mailbox_stores(&mut swarm, &mut outbound_mailbox_stores);
                            } else if !onion_control {
                                match error {
                                    libp2p::request_response::OutboundFailure::DialFailure => {
                                        if !is_dup {
                                            if !bootstrap_peer_ids.contains(&peer) {
                                                redial_contact_hard(
                                                    &mut swarm,
                                                    peer,
                                                    &reconnect_targets,
                                                    &void_bootstraps,
                                                );
                                                swarm
                                                    .behaviour_mut()
                                                    .kad
                                                    .get_providers(peer_dht_record_key(peer));
                                                let _ = event_tx
                                                    .send(NetworkEvent::SendFailedDial(peer))
                                                    .await;
                                            }
                                        }
                                    }
                                    libp2p::request_response::OutboundFailure::ConnectionClosed
                                    | libp2p::request_response::OutboundFailure::Timeout => {
                                        if !bootstrap_peer_ids.contains(&peer) {
                                            let _ = swarm.disconnect_peer_id(peer);
                                            peer_ping_fail_streak.remove(&peer);
                                            redial_contact_hard(
                                                &mut swarm,
                                                peer,
                                                &reconnect_targets,
                                                &void_bootstraps,
                                            );
                                        }
                                    }
                                    libp2p::request_response::OutboundFailure::UnsupportedProtocols => {
                                        if !is_dup {
                                            if bootstrap_peer_ids.contains(&peer) {
                                                let _ = event_tx
                                                    .send(NetworkEvent::Status(
                                                        "❌ Bootstrap без /void/chat — обновите ноду".into(),
                                                    ))
                                                    .await;
                                            } else {
                                                let _ = event_tx
                                                    .send(NetworkEvent::SendFailedUnsupported(peer))
                                                    .await;
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::RequestResponse(libp2p::request_response::Event::InboundFailure { peer, error, .. })) => {
                            debug!("⚠️ [RR] InFailure от пира {}: {:?}", peer, error);
                        }
                        SwarmEvent::ExternalAddrConfirmed { address } => {
                            debug!("🌍 ВНЕШНИЙ АДРЕС ПОДТВЕРЖДЕН: {}", address);
                            if is_circuit_addr(&address) {
                                let relay = relay_peer_id_from_circuit_addr(&address)
                                    .or_else(|| {
                                        bootstrap_peer_ids
                                            .iter()
                                            .copied()
                                            .find(|b| swarm.is_connected(b))
                                    });
                                if let Some(relay) = relay {
                                    relay_circuit_reserved.insert(relay);
                                    relay_hop_pending.remove(&relay);
                                    hop_listen_after.remove(&relay);
                                    emit_hop_ready(&event_tx, relay, Some(address.clone()));
                                }
                            } else if !relay_circuit_reserved.is_empty() {
                                publish_self_in_dht(
                                    &mut swarm.behaviour_mut().kad,
                                    local_peer_id,
                                );
                                kad_bootstrap_after.get_or_insert(
                                    Instant::now() + Duration::from_secs(30),
                                );
                                let _ = event_tx
                                    .send(NetworkEvent::Status(
                                        "🌍 ГЛОБАЛЬНЫЙ АДРЕС: Вы доступны из интернета!".into(),
                                    ))
                                    .await;
                            }

                            let extracted_ip = address.iter().find_map(|p| match p {
                                libp2p::multiaddr::Protocol::Ip4(ip) => Some(ip.to_string()),
                                libp2p::multiaddr::Protocol::Ip6(ip) => Some(ip.to_string()),
                                _ => None,
                            });
                            if let Some(ip) = extracted_ip {
                                if !is_circuit_addr(&address) {
                                    let _ = event_tx
                                        .send(NetworkEvent::PublicIpConfirmed(ip))
                                        .await;
                                }
                            }
                        }
                        SwarmEvent::Dialing { peer_id, connection_id } => {
                            info!(
                                "dialing peer={:?} conn={:?}",
                                peer_id.map(|p| p.to_string()),
                                connection_id
                            );
                        }
                        SwarmEvent::ConnectionEstablished { peer_id, connection_id, ref endpoint, num_established, .. } => {
                            let connected_count = swarm.connected_peers().count();
                            let is_quic_ep = match endpoint {
                                libp2p::core::ConnectedPoint::Dialer { address, .. } => {
                                    addr_is_quic_v1(address)
                                }
                                libp2p::core::ConnectedPoint::Listener { local_addr, .. } => {
                                    addr_is_quic_v1(local_addr)
                                }
                            };
                            let is_circuit_ep = connected_point_is_circuit(endpoint);
                            let is_boot_peer = !is_circuit_ep
                                && (bootstrap_peer_ids.contains(&peer_id)
                                    || matches!(
                                        endpoint,
                                        libp2p::core::ConnectedPoint::Dialer { address, .. }
                                            if is_direct_bootstrap_tcp(address, &void_bootstraps)
                                    ));
                            // QUIC к bootstrap рвёт TCP. Второй TCP до Hop Ack
                            // часто и есть Reserve (listen_on, если ещё нет
                            // записи в relay client) — закрывать нельзя, иначе
                            // нода пишет reservation accepted, а UI «Hop…».
                            if is_boot_peer && u32::from(num_established) > 1 {
                                let drop_extra = is_quic_ep
                                    || relay_circuit_reserved.contains(&peer_id);
                                if drop_extra {
                                warn!(
                                        "drop extra bootstrap {:?} n={} quic={} hop={} peer={}",
                                    connection_id,
                                    num_established,
                                        is_quic_ep,
                                        relay_circuit_reserved.contains(&peer_id),
                                    &peer_id.to_string()[..8.min(peer_id.to_string().len())]
                                );
                                let _ = swarm.close_connection(connection_id);
                                continue;
                                }
                            }
                            debug!("✅ СОЕДИНЕНО: {}. Endpoint: {:?}. Всего пиров: {} (conn #{})", peer_id, endpoint, connected_count, num_established);
                            if let Some(address) = connected_point_remote_tcp(endpoint) {
                                let ep = addr_endpoint_key(address);
                                let our_bootstrap_dial = {
                                    let g = bootstrap_ep_gate();
                                    g.inflight.contains(&ep) || g.live.contains(&ep)
                                };
                                // Только прямой TCP. Circuit к контакту через тот же
                                // host:port не должен считаться сессией с нодой.
                                // 147.78.64.22 — всегда нода, даже если vault без этого IP.
                                if !is_circuit_addr(address)
                                    && addr_is_tcp(address)
                                    && !addr_is_quic_v1(address)
                                    && (is_void_bootstrap_host(address)
                                        || our_bootstrap_dial
                                        || is_direct_bootstrap_tcp(address, &void_bootstraps))
                                {
                                    bootstrap_ep_mark_live(address, true);
                                    if peer_id != local_peer_id {
                                        bootstrap_peer_ids.insert(peer_id);
                                        configured_bootstrap_ids.insert(peer_id);
                                        queue_store_clear_for_dest(peer_id);
                                        fetch_mailbox_after = Some(Instant::now());
                                        republish_local_prekeys(
                                            &mut swarm,
                                            &local_key,
                                            local_peer_id,
                                            &bootstrap_peer_ids,
                                            &mut outbound_prekey_puts,
                                        );
                                        register_queues_on_bootstrap(
                                            &mut swarm,
                                            peer_id,
                                            &owned_queues,
                                            &prev_queues,
                                            &mut pending_queue_creates,
                                        );
                                        let mut rewritten = Vec::new();
                                        let next = if is_void_bootstrap_host(address) {
                                            normalize_peer_addr(void_node_tcp_addr(), peer_id)
                                        } else if let Some(tcp) =
                                            bootstrap_tcp_dial_addr(address)
                                        {
                                            normalize_peer_addr(tcp, peer_id)
                                        } else {
                                            normalize_peer_addr(
                                                strip_p2p_protocols(address.clone()),
                                                peer_id,
                                            )
                                        };
                                        for ma in void_bootstraps.iter_mut() {
                                            if addr_endpoint_key(ma) != addr_endpoint_key(&next)
                                            {
                                                continue;
                                            }
                                            if *ma != next {
                                                *ma = next.clone();
                                                rewritten.push(next.to_string());
                                            }
                                        }
                                        if rewritten.is_empty()
                                            && !void_bootstraps.contains(&next)
                                        {
                                            void_bootstraps.push(next.clone());
                                            rewritten.push(next.to_string());
                                        }
                                        if rewritten.is_empty() {
                                            rewritten.push(next.to_string());
                                        }
                                        bootstrap_peer_ids
                                            .extend(bootstrap_peer_ids_from(&void_bootstraps));
                                        configured_bootstrap_ids.insert(peer_id);
                                        onion_rt_set_keys(
                                            onion_keys.clone(),
                                            bootstrap_peer_ids.clone(),
                                            local_peer_id,
                                        );
                                        onion_rt_set_hop_addrs(bootstrap_addrs_by_peer(
                                            &void_bootstraps,
                                        ));
                                        let _ = event_tx
                                            .send(NetworkEvent::BootstrapSession {
                                                peer: peer_id,
                                                up: true,
                                            })
                                            .await;
                                        let _ = event_tx
                                            .send(NetworkEvent::BootstrapsLearned(rewritten))
                                            .await;
                                    }
                                    info!(
                                        "bootstrap TCP живой {} peer={}",
                                        address, peer_id
                                    );
                                }
                            }
                            pending_dials.remove(&peer_id);
                            // Соединение установлено — снимаем задание на реконнект.
                            reconnect_queue.remove(&peer_id);
                            bootstrap_fail_streak.remove(&peer_id);
                            peer_ping_fail_streak.remove(&peer_id);
<<<<<<< HEAD
=======
<<<<<<< HEAD
=======
>>>>>>> onion_fix
                            bootstrap_rr_timeout_streak.remove(&peer_id);
                            flush_pending_relay_for_peer(
                                &mut swarm,
                                &mut pending_relay,
                                &mut pending_relay_gates,
                                &mut outbound_mailbox_stores,
                                peer_id,
                                &write_grants,
                            );

>>>>>>> master
                            // Определяем, идёт ли соединение через relay.
                            let is_relay_conn = match endpoint {
                                libp2p::core::ConnectedPoint::Dialer { address, .. } => {
                                    address.to_string().contains("p2p-circuit")
                                }
                                libp2p::core::ConnectedPoint::Listener { local_addr, .. } => {
                                    local_addr.to_string().contains("p2p-circuit")
                                }
                            };
                            if is_relay_conn {
                                relay_peers.insert(peer_id);
                            } else {
                                // Не сбрасываем relay_peers при доп. прямом conn к тому же пиру.
                                if u32::from(num_established) <= 1 {
                                    relay_peers.remove(&peer_id);
                                }
                            }
                            onion_rt_set_relay_peers(relay_peers.clone());

                            if !is_relay_conn {
                                flush_pending_relay_for_peer(
                                    &mut swarm,
                                    &mut pending_relay,
                                    &mut pending_relay_gates,
                                    &mut outbound_mailbox_stores,
                                    peer_id,
                                    &write_grants,
                                );
                            }

                            // Живой dialer-адрес bootstrap нужен для Hop listen
                            // (публичный IP раньше отбрасывался → пустой relay_src).
                            if bootstrap_peer_ids.contains(&peer_id) {
                                if let libp2p::core::ConnectedPoint::Dialer { address, .. } =
                                    endpoint
                                {
                                    if !is_junk_addr(address)
                                        && !address.to_string().contains("p2p-circuit")
                                        && addr_is_tcp(address)
                                        && !addr_is_quic_v1(address)
                                    {
                                        let list =
                                            reconnect_targets.entry(peer_id).or_default();
                                        if !list.contains(address) {
                                            list.insert(0, address.clone());
                                        }
                                        bootstrap_hop_addr.insert(
                                            peer_id,
                                            strip_p2p_protocols(address.clone()),
                                        );
                                        // Hop только после Identify (hop_tick / Received).
                                        // listen_on здесь — Reserve по полуживому conn.
                                    }
                                }
                            }

                            if u32::from(num_established) > 1 {
                                // Доп. TCP/QUIC к тому же пиру — не шлём второй Hello
                                // и не дёргаем mailbox заново.
                                continue;
                            }
                            if !bootstrap_peer_ids.contains(&peer_id)
                                && !relay_circuit_reserved.is_empty()
                            {
                                publish_self_in_dht(&mut swarm.behaviour_mut().kad, local_peer_id);
                            }

                             if peer_id != local_peer_id {
                                 // Контакты через circuit — только после Hop Ack,
                                 // иначе Listen/circuit делают второй dial к ноде.
                                 // E2EE только с VOID-чат пирами, не с bootstrap/DHT-узлами.
                                 let needs_handshake = !sessions.contains_key(&peer_id)
                                     && !bootstrap_peer_ids.contains(&peer_id);
                                 if needs_handshake {
                                     let now_hs = chrono::Local::now().format("%H:%M:%S").to_string();
                                     let _ = ensure_e2ee_handshake_started(
                                         &mut swarm,
                                         &local_key,
                                         local_peer_id,
                                         my_public_key,
                                         peer_id,
                                         &sessions,
                                         &mut pending_handshakes,
                                         &mut handshake_started,
                                         &now_hs,
                                         false,
                                     )
                                     .await;
                                 }
                                 let _ = event_tx.send(NetworkEvent::Connected(peer_id)).await;
                                 let _ = event_tx.send(NetworkEvent::Status(format!("✅ СОЕДИНЕНО: {}", &peer_id.to_string()[..8]))).await;
                                 // Bootstrap: Identify + ping сначала, иначе RR/kad.bootstrap
                                 // открывают второй dial и рвут только что поднятый TCP.
                                 // Ящик только у bootstrap — не Query на каждый контакт
                                 // (лишние RR-стримы душат Hop).
                                 // Сразу делимся bootstrap-нодами с любым подключённым VOID-клиентом.
                                 if !bootstrap_peer_ids.contains(&peer_id) {
                                     let gossip = bootstrap_gossip_strings(&void_bootstraps);
                                     let hints =
                                         collect_onion_hints(&onion_keys, &onion_key_sigs, &void_bootstraps, &onion_descs);
                                     if !gossip.is_empty() || !hints.is_empty() {
                                         let _ = rr_send(
                                             &mut swarm,
                                             &peer_id,
                                             V1Packet::BootstrapGossip {
                                                 addrs: gossip,
                                                 onion_keys: hints,
                                             },
                                         );
                                     }
                                     // Просим собеседника набрать НАС через circuit, но только
                                     // если E2EE-сессия уже открыта (при новом соединении DialBack
                                     // уйдёт сразу после успешного Hello, иначе приёмник его отбросит).
                                     if sessions.contains_key(&peer_id) {
                                         send_dial_back_hint(
                                             &mut swarm,
                                             peer_id,
                                             local_peer_id,
                                             &void_bootstraps,
                                             &local_listen_addrs,
                                         );
                                     }
                                 }
                                 // Передаём рабочий multiaddr в UI: для Dialer — кого набирали,
                                 // для Listener — кто пришёл (send_back_addr + /p2p/peer_id).
                                 // UI сохранит его в контактную книгу.
                                 let learned: Option<(Multiaddr, bool)> = match endpoint {
                                     libp2p::core::ConnectedPoint::Dialer { address, .. } => {
                                         // Dialer address is known-good — prefer it.
                                         Some((address.clone(), true))
                                     }
                                     libp2p::core::ConnectedPoint::Listener { send_back_addr, .. } => {
                                         // Ephemeral NAT mapping — keep for LAN hints but never
                                         // ahead of circuit (Windows↔Mac asymmetry).
                                         let mut a = send_back_addr.clone();
                                         a.push(libp2p::multiaddr::Protocol::P2p(peer_id));
                                         Some((a, false))
                                     }
                                 };
                                 if let Some((ref addr, prefer)) = learned {
                                     // Только LAN / circuit — public NAT (даже Dialer) яд для reverse dial.
                                     // Bootstrap-адреса уже сохранены выше.
                                     let usable = is_usable_contact_redial_addr(addr);
                                     if usable {
                                         let list = reconnect_targets.entry(peer_id).or_default();
                                         list.retain(is_usable_contact_redial_addr);
                                         list.retain(|a| a != addr);
                                         if prefer || is_circuit_addr(addr) {
                                             list.insert(0, addr.clone());
                                         } else {
                                             list.push(addr.clone());
                                         }

                                         let _ = event_tx
                                             .send(NetworkEvent::PeerAddress(peer_id, addr.clone()))
                                             .await;
                                     }
                                     // Всегда регистрируем пира для circuit auto-dial.
                                     watch_contact_peer(
                                         &mut reconnect_targets,
                                         peer_id,
                                         &bootstrap_peer_ids,
                                         local_peer_id,
                                     );
                                 }
                             }

                            // JoinViaNode без /p2p/: запоминаем адрес, DHT — только после Identify.
                            // kad.bootstrap() здесь открывает второй TCP и рвёт первый.
                            let is_seed = pending_seed_peers.contains(&peer_id) || pending_seed_bare;
                            if is_seed {
                                let addr = match endpoint {
                                    libp2p::core::ConnectedPoint::Dialer { ref address, .. } => Some(address.clone()),
                                    _ => None,
                                };
                                if let Some(mut addr) = addr {
                                    if peer_id_from_multiaddr(&addr).is_none() {
                                        addr.push(libp2p::multiaddr::Protocol::P2p(peer_id));
                                    }
                                    if peer_id != local_peer_id {
                                        configured_bootstrap_ids.insert(peer_id);
                                    }
                                    if peer_id != local_peer_id && !void_bootstraps.contains(&addr) {
                                        void_bootstraps.push(addr.clone());
                                        bootstrap_peer_ids
                                            .extend(bootstrap_peer_ids_from(&void_bootstraps));
                                        onion_rt_set_keys(
                                            onion_keys.clone(),
                                            bootstrap_peer_ids.clone(),
                                            local_peer_id,
                                        );
                                        onion_rt_set_hop_addrs(bootstrap_addrs_by_peer(
                                            &void_bootstraps,
                                        ));
                                        let learned = vec![addr.to_string()];
                                        fanout_bootstrap_gossip(
                                            &mut swarm,
                                            local_peer_id,
                                            &bootstrap_peer_ids,
                                            learned.clone(),
                                            collect_onion_hints(&onion_keys, &onion_key_sigs, &void_bootstraps, &onion_descs),
                                            None,
                                        );
                                        let _ = event_tx
                                            .send(NetworkEvent::BootstrapsLearned(learned))
                                            .await;
                                    }
                                }
                                pending_seed_bare = false;
                                pending_seed_peers.remove(&peer_id);
                                let _ = event_tx
                                    .send(NetworkEvent::Status(format!(
                                        "🌐 Seed TCP есть ({}). Ждём Identify…",
                                        &peer_id.to_string()[..12]
                                    )))
                                    .await;
                            }
                        },
                        SwarmEvent::ConnectionClosed { peer_id, cause, num_established, connection_id, ref endpoint, .. } => {
                            if num_established == 0 {
                                forget_peer_wire(peer_id);
                            }
                            let connected_count = swarm.connected_peers().count();
                            warn!(
                                "connection closed {} conn={:?} cause={:?} remaining_with_peer={} peers={}",
                                peer_id, connection_id, cause, num_established, connected_count
                            );
                            if num_established == 0 {
                                if let Some(address) = connected_point_remote_tcp(endpoint) {
                                        bootstrap_ep_mark_live(address, false);
                                    }
                                if bootstrap_peer_ids.contains(&peer_id) {
                                    bootstrap_ep_mark_live(&void_node_tcp_addr(), false);
                                }
                            }
                            if bootstrap_peer_ids.contains(&peer_id)
                                && num_established == 0
                                && !connected_point_is_circuit(endpoint)
                            {
                                let quic = matches!(
                                    endpoint,
                                    libp2p::core::ConnectedPoint::Dialer { address, .. }
                                        if addr_is_quic_v1(address)
                                ) || matches!(
                                    endpoint,
                                    libp2p::core::ConnectedPoint::Listener { local_addr, .. }
                                        if addr_is_quic_v1(local_addr)
                                );
                                if !quic {
                                    let _ = event_tx
                                        .send(NetworkEvent::Status(format!(
                                            "❌ Bootstrap TCP закрыт ({:?})",
                                            cause
                                        )))
                                        .await;
                                }
                            }

                            // libp2p may close a duplicate connection while another remains.
                            if num_established > 0 || swarm.is_connected(&peer_id) {
                                continue;
                            }

                            relay_peers.remove(&peer_id);
                            onion_rt_set_relay_peers(relay_peers.clone());
                            // Circuit к контакту не должен снимать Hop/listen на ноде,
                            // даже если PeerId контакта ошибочно попал в bootstrap_peer_ids.
                            let drop_bootstrap_session = bootstrap_peer_ids.contains(&peer_id)
                                && !connected_point_is_circuit(endpoint);
                            if drop_bootstrap_session {
                                pending_store_fail_for_dest(peer_id, &outbound_mailbox_stores);
                                let hop_was_up = relay_circuit_reserved.remove(&peer_id);
                                let _ = relay_hop_pending.remove(&peer_id);
                                relay_listen_attempt_at.remove(&peer_id);
                                bootstrap_hop_addr.remove(&peer_id);
                                *hop_ok_at() = None;
                                if let Some(lid) = relay_hop_listeners.remove(&peer_id) {
                                    let _ = swarm.remove_listener(lid);
                                }
                                hop_listen_after.remove(&peer_id);
                                if hop_was_up {
                                    let _ = event_tx
                                        .send(NetworkEvent::RelayHopLost { relay: peer_id })
                                        .await;
                                }
                                bootstrap_identified.remove(&peer_id);
                                let _ = event_tx
                                    .send(NetworkEvent::BootstrapSession {
                                        peer: peer_id,
                                        up: false,
                                    })
                                    .await;
                            }
                            peer_ping_fail_streak.remove(&peer_id);
                            bootstrap_rr_timeout_streak.remove(&peer_id);

                            // E2EE: при обрыве TCP/QUIC сбрасываем криптосостояние с пиром.
                            // Иначе после рестарта одного клиента второй держит «старый» ratchet
                            // и новые Hello игнорируются (отправлялся только Ack → чат мёртв).
                            drop_e2ee_session(
                                &mut sessions,
                                &mut session_established_at,
                                peer_id,
                            );
                            pending_handshakes.remove(&peer_id);
                            handshake_started.remove(&peer_id);
                            // pending_messages сохраняем — UI/ретрай переотправит после реконнекта.

                            // Планируем переподключение для контактов из vault.
                            // Backoff: 2 с → 5 с → 15 с → 60 с (и далее 60 с).
                            if !drop_bootstrap_session
                                && reconnect_targets.contains_key(&peer_id)
                            {
                                // Не накапливаем reconnect-очередь для уже-диалящихся (swarm сам retry).
                                let attempt = reconnect_queue
                                    .get(&peer_id)
                                    .map(|(_, a)| *a)
                                    .unwrap_or(0);
                                let delay = match attempt {
                                    0 => Duration::from_secs(2),
                                    1 => Duration::from_secs(5),
                                    2 => Duration::from_secs(15),
                                    _ => Duration::from_secs(60),
                                };
                                reconnect_queue.insert(
                                    peer_id,
                                    (Instant::now() + delay, attempt + 1),
                                );
                                debug!(
                                    "🔄 Реконнект запланирован: {} через {}с (попытка {}).",
                                    &peer_id.to_string()[..8],
                                    delay.as_secs(),
                                    attempt + 1
                                );
                            }

                            let _ = event_tx.send(NetworkEvent::Disconnected(peer_id)).await;
                            let any_boot =
                                bootstrap_peer_ids.iter().any(|p| swarm.is_connected(p));
                            if !any_boot {
                                dial_missing_bootstraps(
                                    &mut swarm,
                                    &bootstrap_peer_ids,
                                    &void_bootstraps,
                                );
                            }
                        }
                        SwarmEvent::IncomingConnection { local_addr, send_back_addr, .. } => {
                            debug!("📥 Входящее соединение: from {:?} to {:?}", send_back_addr, local_addr);
                        },

                        SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                            if peer_id.is_none() {
                                let mut g = bootstrap_ep_gate();
                                let live = g.live.clone();
                                let failed: Vec<String> = g
                                    .inflight
                                    .iter()
                                    .filter(|k| !live.contains(*k))
                                    .cloned()
                                    .collect();
                                for k in failed {
                                    g.inflight.remove(&k);
                                    g.inflight_at.remove(&k);
                                    g.cooldown_until.insert(
                                        k,
                                        Instant::now() + Duration::from_secs(2),
                                    );
                                }
                                drop(g);
                                if !swarm_has_bootstrap_tcp(&swarm, &bootstrap_peer_ids) {
                                    dial_missing_bootstraps(
                                        &mut swarm,
                                        &bootstrap_peer_ids,
                                        &void_bootstraps,
                                    );
                                }
                            }
                            let now = chrono::Local::now().format("%H:%M:%S").to_string();
                            let peer_str = peer_id
                                .map(|p| format!("{}...", &p.to_string()[..8]))
                                .unwrap_or_else(|| "?".into());

                             let err_str = error.to_string();
                             // 10048 (AddrInUse), Timeout, Handshake, DNS Resolve — игнорируем в UI
                             let is_noise = err_str.contains("64000") ||
                                           err_str.contains("10048") ||
                                           err_str.contains("Timeout") ||
                                           err_str.contains("Handshake") ||
                                           err_str.contains("ResolveError") ||
                                           err_str.contains("No Matching Records Found");

                             if !is_noise {
                                 debug!("❌ ОШИБКА ИСХОДЯЩЕГО СОЕДИНЕНИЯ (peer: {}): {:?}", peer_str, error);
                                 // Do not toast transient dial noise (bootstrap failover etc.).
                             } else {
                                 // В консоли пишем кратко
                                 if err_str.contains("Timeout") || err_str.contains("Handshake") {
                                     debug!("ℹ️ [{}] Тайм-аут с {}. Проверьте ФАЙРВОЛ на обоих сторонах!", now, peer_str);
                                 } else if err_str.contains("10048") {
                                     debug!("ℹ️ [{}] Ошибка 10048 (нормально для Windows): {}", now, peer_str);
                                 } else {
                                     debug!("ℹ️ [{}] Техническая задержка/отказ (peer: {}): {}", now, peer_str, err_str);
                                 }
                             }

                            if let Some(p) = peer_id {
                                pending_dials.remove(&p);
                                dial_backoff.insert(p, std::time::Instant::now());
                                if !bootstrap_peer_ids.contains(&p) {
                                    note_circuit_fail(p);
                                }
                                // listen_on(/p2p-circuit) сам может дать DialFailure,
                                // пока TCP к ноде жив — это не падение bootstrap.
                                if bootstrap_peer_ids.contains(&p) && !swarm.is_connected(&p) {
                                    let streak = bootstrap_fail_streak.entry(p).or_insert(0);
                                    *streak = streak.saturating_add(1);
                                    debug!(
                                        "bootstrap {} fail streak={}",
                                        &p.to_string()[..8.min(p.to_string().len())],
                                        *streak
                                    );
                                    if !void_bootstraps.is_empty() {
                                        let n = void_bootstraps.len();
                                        for step in 1..=n {
                                            let idx = (bootstrap_failover_idx + step) % n;
                                            let ma = &void_bootstraps[idx];
                                            if let Some(next_pid) = peer_id_from_multiaddr(ma) {
                                                if next_pid == p {
                                                    continue;
                                                }
                                                if swarm.is_connected(&next_pid) {
                                                    continue;
                                                }
                                                if bootstrap_fail_streak
                                                    .get(&next_pid)
                                                    .copied()
                                                    .unwrap_or(0)
                                                    > 8
                                                {
                                                    continue;
                                                }
                                                // Back off if we just failed this peer.
                                                if dial_backoff
                                                    .get(&next_pid)
                                                    .is_some_and(|t| t.elapsed() < Duration::from_secs(3))
                                                {
                                                    continue;
                                                }
                                                bootstrap_failover_idx = idx;
                                                dial_bootstrap_direct(
                                                    &mut swarm,
                                                    next_pid,
                                                    vec![ma.clone()],
                                                );
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                        },
                        SwarmEvent::IncomingConnectionError { error, .. } => {
                            let err_str = error.to_string();
                            if !err_str.contains("Handshake") && !err_str.contains("Timeout") {
                                let _ = event_tx.send(NetworkEvent::Status(
                                    format!("❌ Входящее подключение отклонено: {}", error)
                                )).await;
                            }
                        },

                        SwarmEvent::Behaviour(ChatBehaviourEvent::Identify(identify::Event::Received { peer_id, info, .. })) => {
                            let now = chrono::Local::now().format("%H:%M:%S").to_string();
                            let has_chat = peer_advertises_void_chat(&info);
                            let is_void_node = peer_is_void_bootstrap(&info);
                            if has_chat && !is_void_node {
                                identified_onion_hops.remove(&peer_id);
                                if bootstrap_peer_ids.remove(&peer_id) {
                                    onion_rt_set_keys(
                                        onion_keys.clone(),
                                        bootstrap_peer_ids.clone(),
                                        local_peer_id,
                                    );
                                    warn!(
                                        "Identify: {} — VOID-чат, не relay-нода",
                                        &peer_id.to_string()[..12.min(peer_id.to_string().len())]
                                    );
                                }
                            }
                            let is_bootstrap = is_void_node
                                || (bootstrap_peer_ids.contains(&peer_id) && !has_chat);
                            debug!(
                                "[{}] 🆔 Identify: {} — {} listen, {} протоколов{}",
                                now,
                                peer_id,
                                info.listen_addrs.len(),
                                info.protocols.len(),
                                if has_chat {
                                    ""
                                } else if is_bootstrap {
                                    "  (bootstrap/relay)"
                                } else if info.protocol_version == VOID_IDENTIFY_PROTOCOL {
                                    "  (VOID-клиент, список протоколов ещё неполный)"
                                } else {
                                    "  ⚠️ БЕЗ /void/chat/1.0.0 (чужая версия)"
                                }
                            );
                            if is_bootstrap {
                                bootstrap_peer_ids.insert(peer_id);
                                if info
                                    .agent_version
                                    .split(';')
                                    .any(|part| part.trim() == "cbor=1")
                                {
                                    note_peer_wire(peer_id, crate::protocol::HELLO_CAPS);
                                }
                                if info
                                    .agent_version
                                    .split(';')
                                    .any(|part| part.trim() == "mboxcbor=1")
                                {
                                    note_peer_mbox_cbor(peer_id);
                                }
                                if swarm.is_connected(&peer_id) {
                                    let _ = event_tx
                                        .send(NetworkEvent::BootstrapSession {
                                            peer: peer_id,
                                            up: true,
                                        })
                                        .await;
                                }
                                if let Some(pk) =
                                    crate::onion::parse_pk_from_agent(&info.agent_version)
                                {
                                    let sig_ok = match crate::onion::parse_osig_from_agent(
                                        &info.agent_version,
                                    ) {
                                        Some(sig) if verify_onion_pk_sig(peer_id, &pk, &sig) => {
                                            onion_key_sigs.insert(peer_id, sig);
                                            true
                                        }
                                        Some(_) => {
                                            warn!(
                                                "[{}] 🧅 Identify onion-ключ {} — подпись не сходится, ключ не беру",
                                                now,
                                                &peer_id.to_string()[..8.min(peer_id.to_string().len())]
                                            );
                                            false
                                        }
                                        None => {
                                            // Старая нода: Noise уже подтвердил PeerId, gossip этот ключ не отдаём.
                                            onion_key_sigs.remove(&peer_id);
                                            true
                                        }
                                    };
                                    if sig_ok {
                                        let prev_epoch = onion_descs
                                            .get(&peer_id)
                                            .map(|d| d.epoch)
                                            .unwrap_or(0);
                                        let epoch = crate::onion::parse_epoch_from_agent(
                                            &info.agent_version,
                                        )
                                        .unwrap_or(0);
                                        let not_after = crate::onion::parse_until_from_agent(
                                            &info.agent_version,
                                        )
                                        .unwrap_or(0);
                                        let operator = crate::onion::parse_op_from_agent(
                                            &info.agent_version,
                                        )
                                        .unwrap_or_default();
                                        let sig2 = crate::onion::parse_osig2_from_agent(
                                            &info.agent_version,
                                        );
                                        let desc_ok = sig2.as_ref().is_some_and(|s| {
                                            onion_desc_fresh(epoch, not_after, unix_now())
                                                && verify_onion_desc(
                                                    peer_id, &pk, epoch, not_after, &operator, s,
                                                )
                                        });
                                        let higher = desc_ok && epoch > prev_epoch;
                                        let same_pk = match onion_keys.get(&peer_id) {
                                            None => true,
                                            Some(old) => old == &pk,
                                        };
                                        if higher || same_pk {
                                            onion_keys.insert(peer_id, pk);
                                            if desc_ok && epoch >= prev_epoch {
                                                if let Some(sig2) = sig2 {
                                                    let desc = crate::onion::HopDesc {
                                                        pk,
                                                        epoch,
                                                        not_after,
                                                        operator,
                                                        sig2,
                                                    };
                                                    onion_descs.insert(peer_id, desc.clone());
                                                    onion_rt_set_keys(
                                                        onion_keys.clone(),
                                                        bootstrap_peer_ids.clone(),
                                                        local_peer_id,
                                                    );
                                                    onion_rt_put_desc(peer_id, desc);
                                                }
                                            }
                                        }
                                        identified_onion_hops.insert(peer_id);
                                        onion_rt_set_keys(
                                            onion_keys.clone(),
                                            bootstrap_peer_ids.clone(),
                                            local_peer_id,
                                        );
                                        debug!(
                                            "[{}] 🧅 onion-ключ bootstrap {}",
                                            now,
                                            &peer_id.to_string()[..8.min(peer_id.to_string().len())]
                                        );
                                    }
                                } else {
                                    identified_onion_hops.remove(&peer_id);
                                }
                                if swarm.is_connected(&peer_id)
                                    && bootstrap_identified.insert(peer_id)
                                {
                                    if !bootstrap_hop_addr.contains_key(&peer_id) {
                                        if let Some(list) = reconnect_targets.get(&peer_id) {
                                            if let Some(a) = list.iter().find(|a| {
                                                addr_is_tcp(a)
                                                    && !addr_is_quic_v1(a)
                                                    && !is_circuit_addr(a)
                                                    && !is_junk_addr(a)
                                            }) {
                                                bootstrap_hop_addr.insert(
                                                    peer_id,
                                                    strip_p2p_protocols(a.clone()),
                                                );
                                            }
                                        }
                                    }
                                    if !relay_circuit_reserved.contains(&peer_id)
                                        && !relay_peers.contains(&peer_id)
                                    {
                                        // Не listen_on в том же тике, что Identify:
                                        // relay client ещё без этого conn → второй
                                        // dial на Reserve.
                                        hop_listen_after.entry(peer_id).or_insert(
                                            Instant::now() + Duration::from_millis(1500),
                                        );
                                    }
                                    // Kademlia (add_address / provide / put) до Hop Ack
                                    // открывает второй TCP к той же ноде.
                                }
                            }
                            // Первый identify часто приходит до регистрации /void/chat/1.0.0.
                            // Не удаляем VOID-клиентов и bootstrap из контактов ошибочно.
                            if !has_chat
                                && !is_bootstrap
                                && info.protocol_version != VOID_IDENTIFY_PROTOCOL
                                && !info.protocols.is_empty()
                                && peer_id != local_peer_id
                            {
                                let _ = event_tx
                                    .send(NetworkEvent::PeerIsNotVoidChat(peer_id))
                                    .await;
                            }
                            if has_chat
                                && !is_bootstrap
                                && !sessions.contains_key(&peer_id)
                                && swarm.is_connected(&peer_id)
                                && peer_id != local_peer_id
                            {
                                let _ = ensure_e2ee_handshake_started(
                                    &mut swarm,
                                    &local_key,
                                    local_peer_id,
                                    my_public_key,
                                    peer_id,
                                    &sessions,
                                    &mut pending_handshakes,
                                    &mut handshake_started,
                                    &now,
                                    false,
                                )
                                .await;
                            }
                            let mut bootstrap_learned: Vec<String> = Vec::new();
                            for addr in info.listen_addrs {
                                if is_junk_addr(&addr) {
                                    continue;
                                }
                                if is_bootstrap && (addr_is_quic_v1(&addr) || !addr_is_tcp(&addr)) {
                                    let _ = swarm
                                        .behaviour_mut()
                                        .kad
                                        .remove_address(&peer_id, &addr);
                                    continue;
                                }
                                let a = normalize_peer_addr(addr.clone(), peer_id);
                                // Bootstrap — публичные IP ок. Чат-пиры: только LAN/circuit.
                                // Иначе Identify травит vault ядовитыми NAT listen и
                                // Windows не может найти Mac (dial hangs → NotDialing).
                                let keep = is_bootstrap
                                    || is_usable_contact_redial_addr(&a);
                                if !keep {
                                    continue;
                                }
                                // Один TCP bootstrap уже в kad (ниже / hop_addr).
                                // add_address всех Identify listen → kad.bootstrap()
                                // параллельно набирает ту же ноду 5–7 раз.
                                if !is_bootstrap {
                                    swarm.behaviour_mut().kad.add_address(&peer_id, a.clone());
                                }

                                if peer_id != local_peer_id {
                                    let list = reconnect_targets.entry(peer_id).or_default();
                                    if !is_bootstrap {
                                        list.retain(is_usable_contact_redial_addr);
                                    }
                                    if !list.contains(&a) {
                                        list.push(a.clone());
                                    }
                                }

                                if is_bootstrap
                                    && peer_id != local_peer_id
                                    && addr_is_tcp(&a)
                                    && !is_circuit_addr(&a)
                                {
                                    bootstrap_learned.push(a.to_string());
                                }

                                if has_chat && peer_id != local_peer_id {
                                    let _ = event_tx
                                        .send(NetworkEvent::PeerAddress(peer_id, a))
                                        .await;
                                }
                            }
                            if !bootstrap_learned.is_empty() {
                                let parsed: Vec<Multiaddr> = bootstrap_learned
                                    .iter()
                                    .filter_map(|s| s.parse().ok())
                                    .collect();
                                let added = merge_bootstraps_into_swarm(
                                    &mut swarm,
                                    &mut void_bootstraps,
                                    &mut bootstrap_peer_ids,
                                    &parsed,
                                    false,
                                );
                                if added > 0 {
                                    fanout_bootstrap_gossip(
                                        &mut swarm,
                                        local_peer_id,
                                        &bootstrap_peer_ids,
                                        bootstrap_learned.clone(),
                                        collect_onion_hints(&onion_keys, &onion_key_sigs, &void_bootstraps, &onion_descs),
                                        None,
                                    );
                                    let _ = event_tx
                                        .send(NetworkEvent::BootstrapsLearned(bootstrap_learned))
                                        .await;
                                }
                            }
                            let was_seed = pending_seed_peers.remove(&peer_id);
                            if was_seed || pending_seed_bare {
                                pending_seed_bare = false;
                                if !relay_circuit_reserved.is_empty() {
                                    kad_bootstrap_after.get_or_insert(
                                        Instant::now() + Duration::from_secs(30),
                                    );
                                }
                                let _ = event_tx
                                    .send(NetworkEvent::Status(format!(
                                        "🌐 Вход в сеть через {}: DHT-bootstrap запущен.",
                                        &peer_id.to_string()[..12]
                                    )))
                                    .await;
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::Identify(identify::Event::Sent { peer_id, .. })) => {
                            debug!("🆔 Identify: Отправлена информация пиру {}", peer_id);
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::Identify(identify::Event::Error { peer_id, error, .. })) => {
                            let err_str = error.to_string();
                            let err_lower = err_str.to_lowercase();
                            if err_lower.contains("negotiat") || err_lower.contains("failed to negotiate") || err_lower.contains("support") {
                                debug!("❌ [КРИТИЧНО] Identify: Несовпадение версий с {}.", peer_id);
                                debug!("🔥 Срочно ОБНОВИТЕ другое приложение и ЗАКРОЙТЕ старые процессы!");
                                let _ = event_tx.send(NetworkEvent::Status(
                                    format!("❌ ОШИБКА: Пир {}... использует СТАРУЮ ВЕРСИЮ!", &peer_id.to_string()[..8])
                                )).await;
                            } else {
                                debug!("🆔 Identify: Ошибка с пиром {}: {:?}", peer_id, error);
                            }
                        }

                        SwarmEvent::Behaviour(ChatBehaviourEvent::Relay(
                            relay::client::Event::ReservationReqAccepted {
                                relay_peer_id,
                                renewal,
                                ..
                            },
                        )) => {
                            info!(
                                "📡 Relay: Hop Ack на {} (renewal={renewal})",
                                &relay_peer_id.to_string()[..8]
                            );
                            relay_circuit_reserved.insert(relay_peer_id);
                            relay_hop_pending.remove(&relay_peer_id);
                            hop_listen_after.remove(&relay_peer_id);
                            if let Some(base) = bootstrap_hop_addr.get(&relay_peer_id) {
                                let kad_addr = normalize_peer_addr(base.clone(), relay_peer_id);
                                swarm.behaviour_mut().kad.add_address(&relay_peer_id, kad_addr);
                            }
                            emit_hop_ready(&event_tx, relay_peer_id, None);
                            if !renewal {
                                kad_bootstrap_after.get_or_insert(
                                    Instant::now() + Duration::from_secs(30),
                                );
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::Relay(
                            relay::client::Event::InboundCircuitEstablished { src_peer_id, .. },
                        )) => {
                            debug!(
                                "📡 Relay: входящий circuit от {}",
                                &src_peer_id.to_string()[..8]
                            );
                            // Входящий circuit бывает только при живой резервации.
                            if let Some(relay) = bootstrap_peer_ids
                                .iter()
                                .copied()
                                .find(|b| swarm.is_connected(b))
                            {
                                if relay_circuit_reserved.insert(relay) {
                                    relay_hop_pending.remove(&relay);
                                    hop_listen_after.remove(&relay);
                                    emit_hop_ready(&event_tx, relay, None);
                                }
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::Relay(
                            relay::client::Event::OutboundCircuitEstablished { relay_peer_id, .. },
                        )) => {
                            debug!(
                                "📡 Relay: исходящий circuit через {}",
                                &relay_peer_id.to_string()[..8]
                            );
                            // STOP к чужому пиру ≠ наша Hop-резервация. Не ставим
                            // Hop OK: иначе UI зелёный, а listen_on так и без Ack.
                            let _ = relay_peer_id;
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::Ping(ev)) => {
                            match ev.result {
                                Ok(_) => {
                                    peer_ping_fail_streak.remove(&ev.peer);
                                }
                                Err(e) => {
                                    let peer = ev.peer;
                                    let streak = peer_ping_fail_streak
                                        .entry(peer)
                                        .and_modify(|n| *n = n.saturating_add(1))
                                        .or_insert(1);
                                    debug!(
                                        "⚠️ Ping fail {} (#{streak}): {:?}",
                                        &peer.to_string()[..8.min(peer.to_string().len())],
                                        e
                                    );
                                    if bootstrap_peer_ids.contains(&peer) {
                                        // Не ждём hop_reservation_confirmed: при zombie TCP
                                        // Hop никогда не подтвердится (deadlock — ping fail #13/#14+
                                        // бесконечно). После 3 подряд сбоев ping рвём zombie TCP;
                                        // ConnectionClosed сразу запустит dial_missing_bootstraps.
                                        if *streak >= 3 {
                                            let ps = peer.to_string();
                                            warn!(
                                                "VOID: bootstrap {} не отвечает на ping (#{}) — рвём zombie TCP и переподключаемся",
                                                &ps[..12.min(ps.len())],
                                                *streak
                                            );
                                            let _ = swarm.disconnect_peer_id(peer);
                                            peer_ping_fail_streak.remove(&peer);
                                            bootstrap_rr_timeout_streak.remove(&peer);
                                        }
                                    } else if *streak >= 4 {
                                        // Zombie: 4 провала ping подряд (~80–160 с) — рвём и перенабираем.
                                        peer_ping_fail_streak.remove(&peer);
                                        let _ = swarm.disconnect_peer_id(peer);
                                        redial_contact_hard(
                                            &mut swarm,
                                            peer,
                                            &reconnect_targets,
                                            &void_bootstraps,
                                        );
                                    } else if *streak >= 2 && reconnect_targets.contains_key(&peer) {
                                        dial_peer_live_circuits(
                                            &mut swarm,
                                            peer,
                                            &void_bootstraps,
                                            false,
                                        );
                                    }
                                }
                            }
                        }

                        SwarmEvent::Behaviour(ChatBehaviourEvent::Kad(kad::Event::OutboundQueryProgressed { id, result, .. })) => {
                            match &result {
                                libp2p::kad::QueryResult::PutRecord(Ok(_)) => {
                                    if let Some(MailboxKadOp::AwaitPut { done }) =
                                        pending_kad_mail.remove(&id)
                                    {
                                        let _ = event_tx
                                            .send(NetworkEvent::OfflineMailboxPublished)
                                            .await;
                                        // DHT Put Ok may settle only when ActiveHandoff
                                        // was created with allow_dht_fallback (no bootstraps).
                                        // With bootstraps, note_dht_ok is a no-op settle.
                                        signal_publish_done(&done, true);
                                    }
                                }
                                libp2p::kad::QueryResult::PutRecord(Err(_)) => {
                                    // Do NOT treat as success (old bug). Relay Store Ack
                                    // may still settle the once-gate; otherwise exit times out.
                                    if let Some(MailboxKadOp::AwaitPut { done: _ }) =
                                        pending_kad_mail.remove(&id)
                                    {
                                        debug!("VOID: DHT mailbox PutRecord failed — waiting relay Ack");
                                    }
                                }
                                libp2p::kad::QueryResult::GetRecord(Ok(
                                    kad::GetRecordOk::FoundRecord(peer_record),
                                )) => {
                                    if let Some(op) = pending_kad_mail.get_mut(&id) {
                                        match op {
                                            MailboxKadOp::MergePut { record_bytes, .. } => {
                                                *record_bytes =
                                                    Some(peer_record.record.value.clone());
                                            }
                                            MailboxKadOp::CachePrekey {
                                                peer: owner,
                                                prekey_bytes,
                                            } => {
                                                match verify_signed_prekey(
                                                    owner,
                                                    &peer_record.record.value,
                                                ) {
                                                    Some(sp)
                                                        if crate::offline_mail::prekey_is_sealable(
                                                            sp,
                                                            crate::offline_mail::prekey_unix_now(),
                                                        ) =>
                                                    {
                                                        *prekey_bytes = Some(sp.pk.to_vec());
                                                    }
                                                    _ => debug!(
                                                        "VOID: DHT prekey {} без подписи или срока — игнор",
                                                        &owner.to_string()[..8.min(owner.to_string().len())]
                                                    ),
                                                }
                                            }
                                            MailboxKadOp::BundleHalf { shared, is_opk } => {
                                                note_bundle_record(shared, *is_opk, &peer_record.record.value);
                                            }
                                            MailboxKadOp::AwaitPut { .. } => {}
                                        }
                                    }
                                }
                                libp2p::kad::QueryResult::GetRecord(Ok(
                                    kad::GetRecordOk::FinishedWithNoAdditionalRecord { .. },
                                )) => {
                                    if let Some(op) = pending_kad_mail.remove(&id) {
                                        match op {
                                            MailboxKadOp::MergePut {
                                                recipient,
                                                new_envelopes,
                                                done,
                                                record_bytes,
                                            } => {
                                                let existing = record_bytes
                                                    .as_deref()
                                                    .and_then(|b| decode_mailbox(b).ok())
                                                    .unwrap_or_default();
                                                let merged =
                                                    merge_envelopes(&existing, &new_envelopes);
                                                put_mailbox_envelopes(
                                                    &mut swarm,
                                                    &mut pending_kad_mail,
                                                    local_peer_id,
                                                    recipient,
                                                    &merged,
                                                    done,
                                                );
                                            }
                                            MailboxKadOp::BundleHalf { shared, is_opk } => {
                                                finish_opk_half(
                                                    shared,
                                                    is_opk,
                                                    &mut swarm,
                                                    &local_key,
                                                    &mut peer_prekeys,
                                                    &mut seal_prekeys,
                                                    &mut opk_sealed,
                                                    &mut relay_mail_store,
                                                    &bootstrap_peer_ids,
                                                    &void_bootstraps,
                                                    local_peer_id,
                                                    &my_public_key_bytes,
                                                    &mut pending_relay,
                                                    &mut pending_relay_gates,
                                                    &mut outbound_mailbox_stores,
                                                    &mut pending_kad_mail,
                                                    &write_grants,
                                                    &stored_mail_ids,
                                                    &outbound_prekey_gets,
                                                    &event_tx,
                                                )
                                                .await;
                                            }
                                            MailboxKadOp::CachePrekey {
                                                peer,
                                                prekey_bytes,
                                            } => {
                                                if let Some(pk_bytes) =
                                                    prekey_bytes.and_then(|bytes| {
                                                        bytes.get(..32).map(|s| {
                                                            let mut arr = [0u8; 32];
                                                            arr.copy_from_slice(s);
                                                            arr
                                                        })
                                                    })
                                                {
                                                    seal_prekeys.insert(peer, pk_bytes);
                                                    remember_peer_prekey(
                                                        &mut peer_prekeys,
                                                        &event_tx,
                                                        peer,
                                                        pk_bytes,
                                                    )
                                                    .await;
                                                }
                                            }
                                            MailboxKadOp::AwaitPut { .. } => {}
                                        }
                                    }
                                }
                                libp2p::kad::QueryResult::GetRecord(Err(_)) => {
                                    if let Some(op) = pending_kad_mail.remove(&id) {
                                        match op {
                                            MailboxKadOp::MergePut {
                                                recipient,
                                                new_envelopes,
                                                done,
                                                ..
                                            } => {
                                                put_mailbox_envelopes(
                                                    &mut swarm,
                                                    &mut pending_kad_mail,
                                                    local_peer_id,
                                                    recipient,
                                                    &new_envelopes,
                                                    done,
                                                );
                                            }
                                            MailboxKadOp::BundleHalf { shared, is_opk } => {
                                                finish_opk_half(
                                                    shared,
                                                    is_opk,
                                                    &mut swarm,
                                                    &local_key,
                                                    &mut peer_prekeys,
                                                    &mut seal_prekeys,
                                                    &mut opk_sealed,
                                                    &mut relay_mail_store,
                                                    &bootstrap_peer_ids,
                                                    &void_bootstraps,
                                                    local_peer_id,
                                                    &my_public_key_bytes,
                                                    &mut pending_relay,
                                                    &mut pending_relay_gates,
                                                    &mut outbound_mailbox_stores,
                                                    &mut pending_kad_mail,
                                                    &write_grants,
                                                    &stored_mail_ids,
                                                    &outbound_prekey_gets,
                                                    &event_tx,
                                                )
                                                .await;
                                            }
                                            MailboxKadOp::AwaitPut { .. }
                                            | MailboxKadOp::CachePrekey { .. } => {}
                                        }
                                    }
                                }
                                _ => {}
                            }
                            match result {
                                libp2p::kad::QueryResult::GetProviders(Ok(ok)) => {
                                    match ok {
                                        kad::GetProvidersOk::FoundProviders { key, providers } => {
                                            if let Some(wanted) = peer_id_from_dht_key(&key) {
                                                if providers.contains(&wanted) {
                                                    debug!(
                                                        "📍 DHT get_providers: {} онлайн (провайдер найден)",
                                                        &wanted.to_string()[..8]
                                                    );
                                                    if let Some(addrs) = kad_local_addrs_for_peer(
                                                        &mut swarm.behaviour_mut().kad,
                                                        wanted,
                                                    ) {
                                                        let _ = event_tx
                                                            .send(NetworkEvent::Status(format!(
                                                                "📍 DHT: {} найден ({} адр.) — набор",
                                                                &wanted.to_string()[..12],
                                                                addrs.len()
                                                            )))
                                                            .await;
                                                        let _ = command_tx_for_mdns.try_send(
                                                            UICommand::DialPeer(wanted, addrs),
                                                        );
                                                    } else {
                                                        dial_peer_best_effort(
                                                            &mut swarm,
                                                            wanted,
                                                            vec![],
                                                            &void_bootstraps,
                                                        );
                                                        let _ = event_tx
                                                            .send(NetworkEvent::Status(format!(
                                                                "📍 DHT: {} зарегистрирован — набор…",
                                                                &wanted.to_string()[..12]
                                                            )))
                                                            .await;
                                                    }
                                                }
                                            }
                                        }
                                        kad::GetProvidersOk::FinishedWithNoAdditionalRecord { .. } => {}
                                    }
                                }
                                libp2p::kad::QueryResult::GetProviders(Err(e)) => {
                                    debug!("⚠️ Kademlia get_providers: {:?}", e);
                                    if let Some(wanted) = peer_id_from_dht_key(e.key()) {
                                        if let Some(addrs) = kad_local_addrs_for_peer(
                                            &mut swarm.behaviour_mut().kad,
                                            wanted,
                                        ) {
                                            let _ = event_tx
                                                .send(NetworkEvent::Status(format!(
                                                    "⏱ DHT providers timeout для {} — локальная таблица ({} адр.)",
                                                    &wanted.to_string()[..8],
                                                    addrs.len()
                                                )))
                                                .await;
                                            let _ = command_tx_for_mdns.try_send(
                                                UICommand::DialPeer(wanted, addrs),
                                            );
                                        }
                                    }
                                }
                                 libp2p::kad::QueryResult::GetClosestPeers(Ok(ok)) => {
                                    debug!(
                                        "🔍 Kademlia: get_closest_peers готов (кандидатов: {}).",
                                        ok.peers.len()
                                    );
                                    let wanted = PeerId::from_bytes(&ok.key).ok();
                                    if let Some(wanted) = wanted {
                                        if let Some(hit) = ok
                                            .peers
                                            .iter()
                                            .find(|p| p.peer_id == wanted && !p.addrs.is_empty())
                                        {
                                            debug!(
                                                "📍 В таблице есть целевой пир {} — набираю ({} адр.)",
                                                &wanted.to_string()[..8],
                                                hit.addrs.len()
                                            );
                                            let _ = command_tx_for_mdns.try_send(UICommand::DialPeer(
                                                hit.peer_id,
                                                hit.addrs.clone(),
                                            ));
                                        } else if ok.peers.is_empty() {
                                            debug!(
                                                "⚠️ Kademlia: 0 кандидатов для {} — пустая таблица DHT (нет bootstrap).",
                                                &wanted.to_string()[..12]
                                            );
                                            let _ = event_tx
                                                .send(NetworkEvent::Status(format!(
                                                    "⚠ DHT пуст (запрос к {}): добавьте seed в «VOID BOOTSTRAP» или VOID_BOOTSTRAP, либо полный multiaddr. Один PeerId без таблицы маршрутов в интернете не наберётся.",
                                                    &wanted.to_string()[..12]
                                                )))
                                                .await;
                                        } else {
                                            debug!(
                                                "⚠️ Пир {} нет среди ответов DHT с адресами — нужен multiaddr, bootstrap или mDNS (LAN).",
                                                &wanted.to_string()[..12]
                                            );
                                            let _ = event_tx
                                                .send(NetworkEvent::Status(format!(
                                                    "⚠ {}: в DHT нет маршрута с адресами. Полный multiaddr собеседника или общий VOID bootstrap.",
                                                    &wanted.to_string()[..8]
                                                )))
                                                .await;
                                        }
                                    }
                                }
                                libp2p::kad::QueryResult::GetClosestPeers(Err(e)) => {
                                    debug!("⚠️ Kademlia get_closest_peers: {:?}", e);
                                    let key = e.key();
                                    if let Some(wanted) = PeerId::from_bytes(key).ok() {
                                        if let Some(addrs) = kad_local_addrs_for_peer(
                                            &mut swarm.behaviour_mut().kad,
                                            wanted,
                                        ) {
                                            let _ = event_tx
                                                .send(NetworkEvent::Status(format!(
                                                    "⏱ DHT timeout для {} — пробую адреса из локальной таблицы ({}).",
                                                    &wanted.to_string()[..8],
                                                    addrs.len()
                                                )))
                                                .await;
                                            let _ = command_tx_for_mdns.try_send(
                                                UICommand::DialPeer(wanted, addrs),
                                            );
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::Kad(kad::Event::RoutingUpdated { peer, addresses, .. })) => {
                            debug!(
                                "📍 Kademlia: маршрут для {} — {} адр.",
                                peer,
                                addresses.len()
                            );
                            if bootstrap_peer_ids.contains(&peer) {
                                for addr in addresses.iter() {
                                    if addr_is_quic_v1(addr) {
                                        let _ = swarm
                                            .behaviour_mut()
                                            .kad
                                            .remove_address(&peer, addr);
                                    }
                                }
                            }
                        }

                        // ─── Файловый sub-протокол /void/file/1.0.0 ─────────
                        SwarmEvent::Behaviour(ChatBehaviourEvent::FileRr(
                            libp2p::request_response::Event::Message { peer, message, .. },
                        )) => {
                            let now = chrono::Local::now().format("%H:%M:%S").to_string();
                            match message {
                                libp2p::request_response::Message::Request {
                                    request,
                                    channel,
                                    ..
                                } => {
                                    use file_transfer::FilePacket;
                                    if let Err(reason) =
                                        file_transfer::validate_inbound_file_packet(&request)
                                    {
                                        warn!(
                                            target: "void_net",
                                            peer = %peer,
                                            "FILE RR: invalid packet: {}",
                                            reason
                                        );
                                        let _ = swarm
                                            .behaviour_mut()
                                            .file_rr
                                            .send_response(channel, FilePacket::Ack);
                                        continue;
                                    }
                                    match request {
                                        FilePacket::Offer {
                                            transfer_id,
                                            filename,
                                            total_size,
                                            total_chunks,
                                            sha256,
                                            kind,
                                        } => {
                                            if let Err(reason) = file_transfer::validate_file_offer(
                                                &filename,
                                                total_size,
                                                total_chunks,
                                            ) {
                                                debug!(
                                                    "[{}] 🚫 FILE: отклонён Offer от {}: {}",
                                                    now,
                                                    &peer.to_string()[..8],
                                                    reason
                                                );
                                                let _ = swarm
                                                    .behaviour_mut()
                                                    .file_rr
                                                    .send_response(channel, FilePacket::Ack);
                                                continue;
                                            }
                                            debug!(
                                                "[{}] 📥 FILE[{}]: Offer «{}» от {} ({} чанков, {} байт)",
                                                now,
                                                kind.label(),
                                                filename,
                                                &peer.to_string()[..8],
                                                total_chunks,
                                                total_size
                                            );
                                            let safe = file_transfer::safe_filename(&filename);
                                            let resume = incoming_transfers
                                                .get(&transfer_id)
                                                .is_some_and(|inc| {
                                                    inc.received_count > 0
                                                        && inc.total_size == total_size
                                                        && inc.total_chunks == total_chunks
                                                        && inc.sha256 == sha256
                                                        && inc.filename == safe
                                                });
                                            if !resume {
                                                let incoming =
                                                    file_transfer::IncomingTransfer::new(
                                                        peer,
                                                        transfer_id,
                                                        safe.clone(),
                                                        total_size,
                                                        total_chunks,
                                                        sha256,
                                                        kind,
                                                    );
                                                incoming_transfers.insert(transfer_id, incoming);
                                            } else {
                                                crate::voice::voice_log(&format!(
                                                    "resume incoming {}",
                                                    transfer_id_to_hex(&transfer_id)
                                                ));
                                            }
                                            let _ = swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_response(channel, FilePacket::Ack);

                                            if file_transfer::is_voice_filename(&safe) {
                                                if let Some(inc) =
                                                    incoming_transfers.get_mut(&transfer_id)
                                                {
                                                    inc.save_dir = Some(
                                                        file_transfer::voice_dir_absolute()
                                                            .display()
                                                            .to_string(),
                                                    );
                                                }
                                            } else if let Some(inc) =
                                                incoming_transfers.get_mut(&transfer_id)
                                            {
                                                inc.save_dir = Some(
                                                    file_transfer::file_cache_dir()
                                                        .display()
                                                        .to_string(),
                                                );
                                            }
                                            // Файлы в чате — как голосовые: принимаем сразу, без баннера.
                                            let accept = FilePacket::Accept { transfer_id };
                                            let _ = send_e2ee_file_ctrl(
                                                &mut swarm,
                                                &mut sessions,
                                                peer,
                                                &accept,
                                            );
                                            if swarm.is_connected(&peer) {
                                            swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_request(&peer, accept);
                                            }

                                            let _ = event_tx
                                                .send(NetworkEvent::FileOffer {
                                                    transfer_id,
                                                    from: peer,
                                                    filename: safe,
                                                    total_size,
                                                    kind,
                                                })
                                                .await;
                                            if total_chunks == 0 {
                                                let _ = apply_incoming_file_chunk(
                                                    transfer_id,
                                                    0,
                                                    Vec::new(),
                                                    peer,
                                                    &now,
                                                    &mut incoming_transfers,
                                                    &event_tx,
                                                    &file_cache_key,
                                                )
                                                .await;
                                            }
                                        }
                                        FilePacket::Accept { transfer_id } => {
                                            debug!(
                                                "[{}] ✅ FILE: Accept от {} для {:x?}",
                                                now,
                                                &peer.to_string()[..8],
                                                &transfer_id[..4]
                                            );
                                            if let Some(t) =
                                                outgoing_transfers.get_mut(&transfer_id)
                                            {
                                                t.accepted = true;
                                                t.chunk_inflight = false;
                                                t.last_chunk_at =
                                                    Instant::now() - file_transfer::DIRECT_CHUNK_DELAY;
                                            }
                                            complete_empty_outgoing_file(
                                                transfer_id,
                                                &mut outgoing_transfers,
                                                &event_tx,
                                            )
                                            .await;
                                            // Чанки идут только по E2EE — без сессии Accept
                                            // «есть», а файл не поедет.
                                            if !sessions.contains_key(&peer)
                                                && swarm.is_connected(&peer)
                                            {
                                                let now_hs = chrono::Local::now()
                                                    .format("%H:%M:%S")
                                                    .to_string();
                                                let _ = ensure_e2ee_handshake_started(
                                                    &mut swarm,
                                                    &local_key,
                                                    local_peer_id,
                                                    my_public_key,
                                                    peer,
                                                    &sessions,
                                                    &mut pending_handshakes,
                                                    &mut handshake_started,
                                                    &now_hs,
                                                    false,
                                                )
                                                .await;
                                            }
                                            let _ = swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_response(channel, FilePacket::Ack);
                                        }
                                        FilePacket::Reject { transfer_id, reason } => {
                                            debug!(
                                                "[{}] ✖ FILE: Reject от {}: {}",
                                                now,
                                                &peer.to_string()[..8],
                                                reason
                                            );
                                            outgoing_transfers.remove(&transfer_id);
                                            let _ = swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_response(channel, FilePacket::Ack);
                                            let _ = event_tx
                                                .send(NetworkEvent::FileError {
                                                    transfer_id,
                                                    reason: format!(
                                                        "Отклонено: {}",
                                                        reason
                                                    ),
                                                })
                                                .await;
                                        }
                                        FilePacket::Chunk {
                                            transfer_id,
                                            chunk_index,
                                            data,
                                        } => {
                                            let _ = swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_response(channel, FilePacket::Ack);
                                            // Устаревший путь (plain): совместимость со старыми пирами.
                                            // Без E2EE-сессии voice_ack не отправить — атомарная
                                            // доставка голосовых гарантируется только по /void/chat.
                                            let _ = apply_incoming_file_chunk(
                                                transfer_id,
                                                chunk_index,
                                                data,
                                                peer,
                                                &now,
                                                &mut incoming_transfers,
                                                &event_tx,
                                                &file_cache_key,
                                            )
                                            .await;
                                        }
                                        FilePacket::Cancel { transfer_id } => {
                                            incoming_transfers.remove(&transfer_id);
                                            outgoing_transfers.remove(&transfer_id);
                                            let _ = swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_response(channel, FilePacket::Ack);
                                            let _ = event_tx
                                                .send(NetworkEvent::FileError {
                                                    transfer_id,
                                                    reason: "Передача отменена собеседником."
                                                        .into(),
                                                })
                                                .await;
                                        }
                                        FilePacket::Request { transfer_id } => {
                                            let _ = swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_response(channel, FilePacket::Ack);
                                            let _ = event_tx
                                                .send(NetworkEvent::FileResendRequest {
                                                    from: peer,
                                                    transfer_id,
                                                })
                                                .await;
                                        }
                                        FilePacket::Ack => {
                                            let _ = swarm
                                                .behaviour_mut()
                                                .file_rr
                                                .send_response(channel, FilePacket::Ack);
                                        }
                                    }
                                }
                                libp2p::request_response::Message::Response { .. } => {
                                    // Ack на наши запросы — ничего не делаем.
                                }
                            }
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::FileRr(
                            libp2p::request_response::Event::OutboundFailure {
                                peer,
                                error,
                                ..
                            },
                        )) => {
                            debug!(
                                "⚠️ [FILE RR] OutFailure пиру {}: {:?}",
                                &peer.to_string()[..8],
                                error
                            );
                        }
                        SwarmEvent::Behaviour(ChatBehaviourEvent::FileRr(
                            libp2p::request_response::Event::InboundFailure { peer, error, .. },
                        )) => {
                            debug!(
                                "⚠️ [FILE RR] InFailure от {}: {:?}",
                                &peer.to_string()[..8],
                                error
                            );
                        }

                        _ => {}
                    }
                }
            }
        }
}

#[cfg(feature = "egui-ui")]
pub fn env_flag_true(name: &str) -> bool {
    std::env::var(name)
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("yes"))
        .unwrap_or(false)
}

#[cfg(test)]
mod hop_listen_tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn pid() -> PeerId {
        PeerId::from(Keypair::generate_ed25519().public())
    }

    #[test]
    fn hop_addr_from_live_dialer_without_p2p() {
        let relay = pid();
        let live: Multiaddr = "/ip4/147.78.64.22/tcp/4001".parse().unwrap();
        let mut hop = HashMap::new();
        hop.insert(relay, live);
        let ma = hop_circuit_listen_addr(relay, &hop, &[], &HashMap::new()).expect("listen addr");
        let s = ma.to_string();
        assert!(s.contains("p2p-circuit"), "{s}");
        assert!(s.contains(&relay.to_string()), "{s}");
        assert!(s.contains("/tcp/4001"), "{s}");
        assert!(!addr_is_quic_v1(&ma));
    }

    #[test]
    fn hop_addr_rewrites_stale_vault_peer_id() {
        let relay = pid();
        let stale = pid();
        let vault: Multiaddr = format!("/ip4/1.2.3.4/tcp/4001/p2p/{stale}")
            .parse()
            .unwrap();
        let live: Multiaddr = "/ip4/1.2.3.4/tcp/4001".parse().unwrap();
        let mut hop = HashMap::new();
        hop.insert(relay, live);
        let ma = hop_circuit_listen_addr(relay, &hop, &[vault], &HashMap::new()).expect("listen addr");
        let s = ma.to_string();
        assert!(s.contains(&relay.to_string()), "{s}");
        assert!(!s.contains(&stale.to_string()), "{s}");
        assert!(s.ends_with("/p2p-circuit") || s.contains("/p2p-circuit"), "{s}");
    }

    #[test]
    fn hop_addr_skips_quic() {
        let relay = pid();
        let q: Multiaddr = "/ip4/1.2.3.4/udp/4001/quic-v1".parse().unwrap();
        let mut hop = HashMap::new();
        hop.insert(relay, q);
        assert!(hop_circuit_listen_addr(relay, &hop, &[], &HashMap::new()).is_none());
    }

    #[test]
    fn circuit_to_contact_is_not_direct_bootstrap_tcp() {
        let node = pid();
        let contact = pid();
        let vault: Multiaddr = format!("/ip4/147.78.64.22/tcp/4001/p2p/{node}")
            .parse()
            .unwrap();
        let circuit: Multiaddr = format!(
            "/ip4/147.78.64.22/tcp/4001/p2p/{node}/p2p-circuit/p2p/{contact}"
        )
        .parse()
        .unwrap();
        let direct: Multiaddr = "/ip4/147.78.64.22/tcp/4001".parse().unwrap();
        assert!(!is_direct_bootstrap_tcp(&circuit, &[vault.clone()]));
        assert!(is_direct_bootstrap_tcp(&direct, &[vault]));
        assert_eq!(
            addr_endpoint_key(&circuit),
            addr_endpoint_key(&direct),
            "same host:port must not classify circuit as bootstrap TCP"
        );
        assert!(is_void_bootstrap_host(&direct));
        assert!(!is_void_bootstrap_host(&circuit));
        let lan: Multiaddr = "/ip4/192.168.1.5/tcp/50001".parse().unwrap();
        assert!(!is_void_bootstrap_host(&lan));
    }

    #[test]
    fn expand_dial_addrs_does_not_inject_circuits() {
        let node = pid();
        let contact = pid();
        let vault: Multiaddr = format!("/ip4/147.78.64.22/tcp/4001/p2p/{node}")
            .parse()
            .unwrap();
        let lan: Multiaddr = "/ip4/192.168.1.5/tcp/50001".parse().unwrap();
        let out = expand_dial_addrs(contact, vec![lan.clone()], &[vault]);
        assert!(out.iter().any(|a| a.to_string().contains("192.168.1.5")));
        assert!(
            out.iter().all(|a| !a.to_string().contains("p2p-circuit")),
            "{out:?}"
        );
    }

    #[test]
    fn circuit_addr_without_relay_p2p_parses_none() {
        let a: Multiaddr = "/ip4/147.78.64.22/tcp/4001/p2p-circuit".parse().unwrap();
        assert!(is_circuit_addr(&a));
        assert!(relay_peer_id_from_circuit_addr(&a).is_none());
    }
}

#[cfg(test)]
mod mailbox_onion_path_tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn desc(pk: [u8; 32]) -> crate::onion::HopDesc {
        crate::onion::HopDesc {
            pk,
            epoch: 1,
            not_after: unix_now() + 3600,
            operator: String::new(),
            sig2: Vec::new(),
        }
    }

    #[test]
    fn mailbox_path_dials_entry_not_the_mailbox() {
        let local = Keypair::generate_ed25519().public().to_peer_id();
        let entry = Keypair::generate_ed25519().public().to_peer_id();
        let mailbox = Keypair::generate_ed25519().public().to_peer_id();
        let entry_pk = [3u8; 32];
        let mail_pk = [4u8; 32];
        let mut keys = HashMap::new();
        keys.insert(entry, entry_pk);
        keys.insert(mailbox, mail_pk);
        let mut boots = HashSet::new();
        boots.insert(entry);
        boots.insert(mailbox);
        onion_rt_set_keys(keys, boots, local);
        onion_rt_put_desc(entry, desc(entry_pk));
        onion_rt_put_desc(mailbox, desc(mail_pk));
        let (hops, _) = onion_rt_mailbox_hops(mailbox, std::iter::once(entry)).expect("path");
        assert_eq!(hops[0].0, entry);
        assert_ne!(hops[0].0, mailbox);
        assert_eq!(hops.last().map(|(peer, _)| *peer), Some(mailbox));
        assert!(onion_rt_mailbox_hops(mailbox, std::iter::once(mailbox)).is_none());
    }

    #[test]
    fn mailbox_targets_include_directly_connected_nodes_when_two_live() {
        let local = Keypair::generate_ed25519().public().to_peer_id();
        let node_a = Keypair::generate_ed25519().public().to_peer_id();
        let node_b = Keypair::generate_ed25519().public().to_peer_id();
        let pk_a = [11u8; 32];
        let pk_b = [22u8; 32];
        let mut keys = HashMap::new();
        keys.insert(node_a, pk_a);
        keys.insert(node_b, pk_b);
        let mut boots = HashSet::new();
        boots.insert(node_a);
        boots.insert(node_b);
        onion_rt_set_keys(keys, boots.clone(), local);
        onion_rt_set_relay_peers(HashSet::new());
        onion_rt_put_desc(node_a, desc(pk_a));
        onion_rt_put_desc(node_b, desc(pk_b));

        let both_connected: HashSet<PeerId> = [node_a, node_b].into_iter().collect();
        let targets: HashSet<PeerId> =
            onion_rt_mailbox_targets(&both_connected, &boots, local)
                .into_iter()
                .collect();
        assert!(targets.contains(&node_a), "node_a must be queried via onion through node_b");
        assert!(targets.contains(&node_b), "node_b must be queried via onion through node_a");

        // When node_b is only on a relay circuit, node_a must NOT route through relay-circuit node_b,
        // while node_b CAN route through direct node_a.
        onion_rt_set_relay_peers(std::iter::once(node_b).collect());
        assert!(onion_rt_mailbox_hops(node_a, both_connected.iter().copied()).is_none());
        let (hops_b, _) = onion_rt_mailbox_hops(node_b, both_connected.iter().copied())
            .expect("node_b reachable via direct node_a");
        assert_eq!(hops_b[0].0, node_a);
        assert_eq!(hops_b.last().map(|(p, _)| *p), Some(node_b));
        onion_rt_set_relay_peers(HashSet::new());
    }

    #[test]
    fn full_mlkem_offline_chunk_fits_mailbox_onion_cell() {
        let sender_kp = Keypair::generate_ed25519();
        let recip_kp = Keypair::generate_ed25519();
        let sender_peer = sender_kp.public().to_peer_id();
        let recip_peer = recip_kp.public().to_peer_id();
        let spk_secret = void_session::crypto::StaticSecret::random_from_rng(rand::rngs::OsRng);
        let spk_pub = void_session::crypto::PublicKey::from(&spk_secret);
        let (_kem_dk, kem_ek) = void_session::kem::generate();
        let payload = crate::offline_mail::encode_voice_chunk_payload(
            &[0x5au8; 16],
            0,
            10,
            (crate::offline_mail::OFFLINE_VOICE_CHUNK_SIZE * 10) as u32,
            &vec![0xa5u8; crate::offline_mail::OFFLINE_VOICE_CHUNK_SIZE],
        );
        let env = crate::offline_mail::seal_for_recipient_kem(
            &sender_kp,
            &recip_peer,
            &spk_pub,
            &sender_peer,
            &[0x11u8; 32],
            "fchunk:0123456789abcdef0123456789abcdef:0",
            crate::offline_mail::OFFLINE_FILE_CHUNK_KIND,
            &payload,
            &kem_ek,
        )
        .expect("seal pq chunk");
        let pkt = peer_mailbox_packet(&recip_peer.to_string(), &env);
        assert!(
            envelope_fits_mailbox_onion(&pkt),
            "11 KiB ML-KEM chunk must fit ONION_MAILBOX_MAX_JSON_BYTES"
        );
        let entry = Keypair::generate_ed25519().public().to_peer_id();
        let dest = Keypair::generate_ed25519().public().to_peer_id();
        let local = Keypair::generate_ed25519().public().to_peer_id();
        let hops = vec![(entry, [5u8; 32]), (dest, [6u8; 32])];
        assert!(
            wrap_mailbox_onion(&hops, dest, &pkt, [7u8; 16], local).is_some(),
            "11 KiB ML-KEM chunk must wrap into 64 KiB v2 mailbox onion cell"
        );
        assert!(
            wrap_mailbox_onion_cbor(&hops, dest, &pkt, [7u8; 16], local).is_some(),
            "11 KiB ML-KEM chunk must wrap into 64 KiB v2 CBOR mailbox onion cell"
        );
        // 4 full 11 KiB ML-KEM chunks must fit in a single 64 KiB v2 CBOR reply cell!
        let deliver4 = V1Packet::OfflineMailboxDeliver {
            envelopes: vec![env.clone(), env.clone(), env.clone(), env],
        };
        let reply_cell = crate::protocol::wrap_mailbox_reply_cbor(&hops, local, &deliver4, [8u8; 16]);
        assert!(
            reply_cell.is_some(),
            "4 × 11 KiB ML-KEM chunks must fit inside one 64 KiB CBOR onion reply cell"
        );
    }

    #[test]
    fn outer_id_maps_back_to_original_outbox_item_id() {
        note_outer_item_id("deadbeef12345678", "fchunk:abcd:0");
        assert_eq!(resolve_outer_item_id("deadbeef12345678"), "fchunk:abcd:0");
        assert_eq!(resolve_outer_item_id("unknown-id"), "unknown-id");
    }

    #[test]
    fn queue_store_reject_cooldown_and_clear() {
        let dest = Keypair::generate_ed25519().public().to_peer_id();
        let qid = [0x42u8; 32];
        assert!(!queue_store_is_rejected(dest, qid));
        assert!(queue_store_mark_rejected(dest, qid));
        assert!(!queue_store_mark_rejected(dest, qid));
        assert!(queue_store_is_rejected(dest, qid));
        queue_store_clear_for_queue(qid);
        assert!(!queue_store_is_rejected(dest, qid));
        assert!(queue_store_mark_rejected(dest, qid));
        queue_store_clear_for_dest(dest);
        assert!(!queue_store_is_rejected(dest, qid));
    }

    #[test]
    fn direct_mailbox_store_batches_by_count_and_bytes() {
        let make_env = |id: usize, ct_len: usize| OfflineEnvelope {
            v: 3,
            sender: String::new(),
            sender_pk: [0u8; 32],
            message_id: format!("m{id}"),
            kind: String::new(),
            eph: [1u8; 32],
            nonce: [2u8; 12],
            ct: vec![0xab; ct_len],
            local_kind: String::new(),
        };
        // 43 voice chunks of 25 KiB each: byte cap (384 KiB) packs 15 per batch → 3 batches.
        let chunks: Vec<OfflineEnvelope> = (0..43).map(|i| make_env(i, 25 * 1024)).collect();
        let batches = batch_peer_mailbox_envelopes(&chunks);
        assert_eq!(batches.len(), 3);
        assert_eq!(batches.iter().map(|b| b.len()).sum::<usize>(), 43);
        assert!(batches.iter().all(|b| b.len() <= MAILBOX_STORE_BATCH_MAX));
        assert!(batches
            .iter()
            .all(|b| b.iter().map(|e| e.ct.len()).sum::<usize>() <= MAILBOX_STORE_BATCH_MAX_CT_BYTES));

        // Small envelopes split by count cap (16 per batch).
        let small: Vec<OfflineEnvelope> = (0..35).map(|i| make_env(i, 512)).collect();
        let small_batches = batch_peer_mailbox_envelopes(&small);
        assert_eq!(small_batches.len(), 3);
        assert_eq!(small_batches[0].len(), 16);
        assert_eq!(small_batches[1].len(), 16);
        assert_eq!(small_batches[2].len(), 3);
    }

    #[test]
    fn stale_responder_hello_reply_without_pending_is_ignored() {
        assert!(should_ignore_incoming_hello_as_stale_reply(false, true));
        assert!(!should_ignore_incoming_hello_as_stale_reply(true, true));
        assert!(!should_ignore_incoming_hello_as_stale_reply(false, false));
        assert!(!should_ignore_incoming_hello_as_stale_reply(true, false));
    }

    #[test]
    fn incoming_hello_rejects_older_timestamp() {
        assert!(!incoming_hello_is_older_ts(None, 100));
        assert!(!incoming_hello_is_older_ts(Some(100), 100));
        assert!(!incoming_hello_is_older_ts(Some(100), 101));
        assert!(incoming_hello_is_older_ts(Some(100), 99));
        assert!(!incoming_hello_is_older_ts(Some(100), 0));
    }

    #[test]
    fn stale_e2ee_session_resets_after_unacked_retries_without_decrypt() {
        assert!(!should_reset_stale_e2ee_session(
            Duration::from_secs(2),
            None,
            3,
            None,
        ));
        assert!(!should_reset_stale_e2ee_session(
            Duration::from_secs(10),
            None,
            1,
            None,
        ));
        assert!(!should_reset_stale_e2ee_session(
            Duration::from_secs(10),
            Some(Duration::from_secs(2)),
            3,
            None,
        ));
        assert!(!should_reset_stale_e2ee_session(
            Duration::from_secs(10),
            Some(Duration::from_secs(10)),
            3,
            Some(Duration::from_secs(5)),
        ));
        assert!(should_reset_stale_e2ee_session(
            Duration::from_secs(5),
            None,
            2,
            None,
        ));
        assert!(should_reset_stale_e2ee_session(
            Duration::from_secs(20),
            Some(Duration::from_secs(15)),
            2,
            Some(Duration::from_secs(15)),
        ));
    }

    #[test]
    fn offline_outbox_prioritizes_text_ahead_of_file_chunks() {
        let recipient = Keypair::generate_ed25519().public().to_peer_id();
        let mut items = vec![
            OfflineOutboxItem {
                recipient,
                message_id: "fchunk:aa:0".into(),
                kind: crate::offline_mail::OFFLINE_FILE_CHUNK_KIND.into(),
                payload: vec![1],
            },
            OfflineOutboxItem {
                recipient,
                message_id: "vchunk:bb:0".into(),
                kind: crate::offline_mail::OFFLINE_VOICE_CHUNK_KIND.into(),
                payload: vec![2],
            },
            OfflineOutboxItem {
                recipient,
                message_id: "msg-1".into(),
                kind: "dm".into(),
                payload: vec![3],
            },
            OfflineOutboxItem {
                recipient,
                message_id: "gsync:1".into(),
                kind: "group_sync".into(),
                payload: vec![4],
            },
        ];
        prioritize_offline_outbox_items(&mut items);
        assert_eq!(items[0].message_id, "msg-1");
        assert_eq!(items[1].message_id, "gsync:1");
        assert_eq!(items[2].message_id, "fchunk:aa:0");
        assert_eq!(items[3].message_id, "vchunk:bb:0");
    }
}

