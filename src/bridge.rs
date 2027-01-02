//! Headless runtime for Tauri (and other non-egui frontends).
//! Owns vault unlock, network spawn, journal/outbox, and UI snapshots.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self as std_mpsc, Receiver as StdReceiver, Sender as StdSender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libp2p::Multiaddr;
use libp2p::PeerId;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{info, warn};
use zeroize::{Zeroize, Zeroizing};

use crate::bootstrap::{
    merge_bootstrap_string_lists, migrate_void_bootstrap_txt, parse_peer_id_loose,
    parse_seed_dial_addrs, peer_id_from_multiaddr, void_bootstrap_multiaddrs,
};
use crate::chat_store::ChatJournal;
use crate::crypto;
use crate::file_transfer;
use crate::group::{
    self, build_invite_link, dedupe_members, group_thread_key, parse_invite_link, GroupChat,
    GroupMember,
};
use crate::network::{run_chat_network, NetworkEvent, OfflineOutboxItem, UICommand};
use crate::outbox::{Outbox, OutboxEntry};
use crate::protocol::{
    build_group_sync_json, new_message_id, parse_decrypted_chat_frame, per_peer_voice_transfer_id,
    transfer_id_from_hex, transfer_id_to_hex, ChatMessage, DecryptedChatFrame, FileMeta,
    OutgoingDeliveryStatus,
};
use crate::shared_chat::SharedChatMessages;
use crate::vault::{
    clear_remembered_password, detect_vault_unlock_kind, load_remembered_password,
    save_remembered_password, AddressBookEntry, Storage, VaultUnlockKind,
};
use crate::voice::VoiceRecorder;

const RESEND_GRACE: Duration = Duration::from_secs(1);

fn b64_encode(data: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | data[i + 2] as u32;
        out.push(A[((n >> 18) & 63) as usize] as char);
        out.push(A[((n >> 12) & 63) as usize] as char);
        out.push(A[((n >> 6) & 63) as usize] as char);
        out.push(A[(n & 63) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = (data[i] as u32) << 16;
            out.push(A[((n >> 18) & 63) as usize] as char);
            out.push(A[((n >> 12) & 63) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
            out.push(A[((n >> 18) & 63) as usize] as char);
            out.push(A[((n >> 12) & 63) as usize] as char);
            out.push(A[((n >> 6) & 63) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

fn multiaddr_lan_or_circuit(a: &Multiaddr) -> bool {
    if a.iter()
        .any(|p| matches!(p, libp2p::multiaddr::Protocol::P2pCircuit))
    {
        return true;
    }
    match a.iter().find_map(|p| match p {
        libp2p::multiaddr::Protocol::Ip4(v4) => Some(v4),
        _ => None,
    }) {
        Some(v4) => {
            let o = v4.octets();
            o[0] == 10
                || (o[0] == 192 && o[1] == 168)
                || (o[0] == 172 && (16..=31).contains(&o[1]))
        }
        None => false,
    }
}
const RESEND_DELAY_BASE: Duration = Duration::from_secs(2);
const RESEND_DELAY_MAX: Duration = Duration::from_secs(300);
const SESSION_WAIT_TIMEOUT: Duration = Duration::from_secs(20);
const OFFLINE_DHT_PUBLISH_DEBOUNCE: Duration = Duration::from_millis(200);

fn resend_delay_for_attempt(attempts: u32) -> Duration {
    let exp = attempts.min(6);
    let secs = RESEND_DELAY_BASE.as_secs().saturating_mul(1u64 << exp);
    Duration::from_secs(secs.min(RESEND_DELAY_MAX.as_secs()))
}

/// Outgoing DM waiting for live delivery / DHT / offline handoff (egui parity).
struct PendingSend {
    peer: PeerId,
    text: String,
    message_id: String,
    last_send_at: Instant,
    dht_kicked: bool,
    dht_kicked_at: Option<Instant>,
    attempts: u32,
    awaiting_session: bool,
}

struct PendingFileSend {
    peer: PeerId,
    path: String,
    kind: file_transfer::FileKind,
    last_attempt: Instant,
    message_id: Option<String>,
    transfer_id: Option<[u8; 16]>,
    sender_name: String,
    filename: String,
}

struct PendingVoiceSend {
    peer: PeerId,
    path: String,
    duration_secs: f32,
    message_id: String,
    transfer_id: [u8; 16],
    last_attempt: Instant,
}

#[derive(Clone)]
struct PendingGroupVoice {
    group_id: String,
    members: Vec<PeerId>,
    path: String,
    duration_secs: f32,
    message_id: String,
    transfer_id: [u8; 16],
    last_attempt: Instant,
    attempts: u32,
}

#[derive(Clone)]
struct PendingGroupFile {
    group_id: String,
    members: Vec<PeerId>,
    path: String,
    message_id: String,
    transfer_id: [u8; 16],
    filename: String,
    last_attempt: Instant,
    attempts: u32,
}

fn bootstrap_peer_ids(bootstraps: &[String]) -> HashSet<PeerId> {
    bootstraps
        .iter()
        .filter_map(|s| s.parse::<Multiaddr>().ok())
        .filter_map(|ma| peer_id_from_multiaddr(&ma))
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VaultKindDto {
    CreateProfile,
    OpenWrappedKey,
    MigratePlainMaster,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultStatusDto {
    pub kind: VaultKindDto,
    pub has_remembered_password: bool,
    pub unlocked: bool,
    pub beacon_active: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContactDto {
    pub peer_id: String,
    pub display_name: String,
    pub online: bool,
    pub last_preview: String,
    pub is_group: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessageDto {
    pub id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub text: String,
    pub timestamp: String,
    pub delivery: String,
    pub outgoing: bool,
    pub voice_transfer_id: Option<String>,
    pub voice_duration_secs: Option<f32>,
    /// Absolute path to local WAV when available (for in-chat playback).
    pub voice_path: Option<String>,
    pub file_transfer_id: Option<String>,
    pub file_name: Option<String>,
    pub file_size: Option<u64>,
    pub file_path: Option<String>,
    /// Transfer finished (or abandoned) but the file is no longer on disk.
    #[serde(default)]
    pub file_missing: bool,
    pub group_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupDto {
    pub id: String,
    pub name: String,
    pub creator_id: String,
    pub members: Vec<GroupMemberDto>,
    pub invite_link: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GroupMemberDto {
    pub peer_id: String,
    pub display_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileOfferDto {
    pub transfer_id: String,
    pub from: String,
    pub filename: String,
    pub total_size: u64,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotDto {
    pub unlocked: bool,
    pub nickname: String,
    pub peer_id: String,
    pub public_ip: Option<String>,
    /// Chat contacts currently connected (bootstrap nodes excluded).
    pub connected_peers: usize,
    /// How many configured VOID bootstrap nodes are currently connected.
    pub bootstrap_connected: usize,
    /// True if at least one bootstrap is up, or a chat peer is connected.
    pub network_ok: bool,
    pub listen_addrs: Vec<String>,
    /// True if we have at least one p2p-circuit listen (reachable behind NAT).
    pub relay_reserved: bool,
    /// listen_on(circuit) sent, waiting for ReservationReqAccepted.
    #[serde(default)]
    pub relay_hop_pending: bool,
    /// Planned onion hops (bootstrap PeerIds, entry first).
    #[serde(default)]
    pub onion_hops: Vec<String>,
    /// Last onion / direct packet paths (newest last). Пусто, пока trace выключен (Н-2).
    #[serde(default)]
    pub onion_traces: Vec<OnionTraceDto>,
    #[serde(default)]
    pub onion_trace_enabled: bool,
    pub selected_chat: String,
    pub contacts: Vec<ContactDto>,
    pub messages: Vec<MessageDto>,
    pub bootstraps: Vec<String>,
    pub groups: Vec<GroupDto>,
    pub status_log: Vec<String>,
    pub dht_lines: Vec<String>,
    pub dht_total: usize,
    pub beacon_active: bool,
    pub incoming_files: Vec<FileOfferDto>,
    pub voice_recording: bool,
    #[serde(default)]
    pub voice_recording_secs: f32,
    #[serde(default)]
    pub voice_preview_path: Option<String>,
    #[serde(default)]
    pub voice_preview_duration: Option<f32>,
    /// Монотонный номер снимка — UI отбрасывает запоздалые старые события.
    #[serde(default)]
    pub revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OnionTraceDto {
    /// `out` | `in` | `direct`
    pub dir: String,
    pub dest: String,
    pub hops: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BridgeEvent {
    Snapshot(SnapshotDto),
    Status { text: String },
    Message { chat_id: String },
    Peer { peer_id: String, online: bool },
    Bootstraps { addrs: Vec<String> },
    FileOffer(FileOfferDto),
    FileProgress {
        transfer_id: String,
        sent_chunks: u32,
        total_chunks: u32,
        filename: String,
    },
    FileComplete {
        transfer_id: String,
        filename: String,
        saved_to: String,
    },
}

struct Inner {
    unlocked: bool,
    beacon_active: bool,
    local_peer_id: Option<PeerId>,
    local_nickname: String,
    vault_master_key: Option<Zeroizing<[u8; 32]>>,
    local_static: Option<crypto::StaticSecret>,
    /// Секрет офлайн-почты, выведенный из libp2p-ключа.
    offline_identity: Option<crypto::StaticSecret>,
    identity_key: Option<libp2p::identity::Keypair>,
    offline_prekey_secrets: Vec<crypto::StaticSecret>,
    offline_opks: Vec<crate::offline_mail::OpkSecret>,
    offline_kem_dks: Vec<Vec<u8>>,
    spent_opk: Vec<[u8; 16]>,
    command_tx: Option<mpsc::Sender<UICommand>>,
    messages: SharedChatMessages,
    known_peers: HashMap<PeerId, String>,
    contact_addrs: HashMap<PeerId, Vec<Multiaddr>>,
    connected_peer_ids: HashSet<PeerId>,
    connected_peers: usize,
    listen_addrs: Vec<String>,
    public_ip: Option<String>,
    selected_chat: String,
    void_bootstrap_strings: Vec<String>,
    groups: HashMap<String, GroupChat>,
    left_groups: HashSet<String>,
    status_log: Vec<String>,
    dht_lines: Vec<String>,
    dht_total: usize,
    peer_prekeys: HashMap<PeerId, [u8; 32]>,
    contact_queues: HashMap<PeerId, crate::queue_mail::ContactQueueRecord>,
    group_mls: crate::group_mls::GroupMls,
    outbox_entries: Vec<OutboxEntry>,
    incoming_file_offers: Vec<FileOfferDto>,
    voice_recorder: VoiceRecorder,
    voice_recording: bool,
    pending_sends: Vec<PendingSend>,
    pending_file_sends: Vec<PendingFileSend>,
    pending_voice_sends: Vec<PendingVoiceSend>,
    pending_group_voices: Vec<PendingGroupVoice>,
    pending_group_files: Vec<PendingGroupFile>,
    /// transfer_id hex → absolute WAV path for in-chat playback.
    voice_audio_paths: HashMap<String, String>,
    /// transfer_id hex → local file path for in-chat download/open.
    file_paths: HashMap<String, String>,
    /// Incoming file transfers still in flight (ChatMessage arrived / chunks flowing).
    expecting_files: HashSet<String>,
    voice_preview_path: Option<String>,
    voice_preview_duration: Option<f32>,
    offline_dht_publish_after: Option<Instant>,
    last_outbox_publish_at: Option<Instant>,
    last_group_sync_retry: Option<Instant>,
    offline_mail_processed: HashSet<String>,
    /// Envelope IDs of in-progress offline voice/file chunks & metadata (by lowercase transfer_id).
    /// Only promoted into `offline_mail_processed` once the full attachment is assembled on disk,
    /// so closing the app mid-download never permanently poisons partial chunks.
    pending_offline_env_ids: HashMap<String, Vec<String>>,
    pending_offline_voice: HashMap<String, crate::offline_attach::ChunkBin>,
    pending_offline_files: HashMap<String, crate::offline_attach::ChunkBin>,
    pending_incoming_voice: Vec<ChatMessage>,
    pending_incoming_files: Vec<ChatMessage>,
    held_offline_voice: HashMap<String, Vec<u8>>,
    held_offline_files: HashMap<String, Vec<u8>>,
    snapshot_dirty: bool,
    snapshot_rev: u64,
    /// Confirmed Circuit Relay Hop (ReservationReqAccepted).
    relay_hop_ready: bool,
    /// listen_on(circuit) in flight.
    relay_hop_pending: bool,
    /// PeerId с живым прямым TCP к VOID-ноде (может не совпадать с vault /p2p/).
    live_bootstrap_peers: HashSet<PeerId>,
    onion_hops: Vec<String>,
    onion_traces: Vec<OnionTraceDto>,
    onion_trace_enabled: bool,
}

impl Inner {
    fn new(messages: SharedChatMessages) -> Self {
        Self {
            unlocked: false,
            beacon_active: false,
            local_peer_id: None,
            local_nickname: String::new(),
            vault_master_key: None,
            local_static: None,
            offline_identity: None,
            identity_key: None,
            offline_prekey_secrets: Vec::new(),
            offline_opks: Vec::new(),
            offline_kem_dks: Vec::new(),
            spent_opk: Vec::new(),
            command_tx: None,
            messages,
            known_peers: HashMap::new(),
            contact_addrs: HashMap::new(),
            connected_peer_ids: HashSet::new(),
            connected_peers: 0,
            listen_addrs: Vec::new(),
            public_ip: None,
            selected_chat: String::new(),
            void_bootstrap_strings: Vec::new(),
            groups: HashMap::new(),
            left_groups: HashSet::new(),
            status_log: Vec::new(),
            dht_lines: Vec::new(),
            dht_total: 0,
            peer_prekeys: HashMap::new(),
            contact_queues: HashMap::new(),
            group_mls: crate::group_mls::GroupMls::empty(),
            outbox_entries: Vec::new(),
            incoming_file_offers: Vec::new(),
            voice_recorder: VoiceRecorder::new(),
            voice_recording: false,
            pending_sends: Vec::new(),
            pending_file_sends: Vec::new(),
            pending_voice_sends: Vec::new(),
            pending_group_voices: Vec::new(),
            pending_group_files: Vec::new(),
            voice_audio_paths: HashMap::new(),
            file_paths: HashMap::new(),
            expecting_files: HashSet::new(),
            voice_preview_path: None,
            voice_preview_duration: None,
            offline_dht_publish_after: None,
            last_outbox_publish_at: None,
            last_group_sync_retry: None,
            offline_mail_processed: HashSet::new(),
            pending_offline_env_ids: HashMap::new(),
            pending_offline_voice: HashMap::new(),
            pending_offline_files: HashMap::new(),
            pending_incoming_voice: Vec::new(),
            pending_incoming_files: Vec::new(),
            held_offline_voice: HashMap::new(),
            held_offline_files: HashMap::new(),
            snapshot_dirty: false,
            snapshot_rev: 0,
            relay_hop_ready: false,
            relay_hop_pending: false,
            live_bootstrap_peers: HashSet::new(),
            onion_hops: Vec::new(),
            onion_traces: Vec::new(),
            onion_trace_enabled: false,
        }
    }

    fn recount_connected(&mut self) {
        self.connected_peers = self
            .connected_peer_ids
            .iter()
            .filter(|p| !self.is_bootstrap_peer(p))
            .count();
    }

    fn bootstrap_connected_count(&self) -> usize {
        self.connected_peer_ids
            .iter()
            .filter(|p| self.is_bootstrap_peer(p))
            .count()
    }

    fn is_bootstrap_peer(&self, peer: &PeerId) -> bool {
        self.live_bootstrap_peers.contains(peer)
            || bootstrap_peer_ids(&self.void_bootstrap_strings).contains(peer)
    }

    fn schedule_offline_publish(&mut self) {
        if self.outbox_entries.is_empty() {
            return;
        }
        self.offline_dht_publish_after =
            Some(Instant::now() + OFFLINE_DHT_PUBLISH_DEBOUNCE);
    }

    fn accelerate_offline_publish(&mut self) {
        if !self.outbox_entries.is_empty() {
            self.offline_dht_publish_after = Some(Instant::now());
        }
    }

    fn drop_mailed_attach(&mut self, peer: PeerId, transfer_id: &[u8; 16]) {
        let hex = transfer_id_to_hex(transfer_id);
        let peer_str = peer.to_string();
        let before = self.outbox_entries.len();
        self.outbox_entries.retain(|e| match e {
            OutboxEntry::DirectFile { transfer_id: t, .. }
            | OutboxEntry::DirectVoice { transfer_id: t, .. } => !t.eq_ignore_ascii_case(&hex),
            _ => true,
        });
        let mut changed = self.outbox_entries.len() != before;
        for entry in &mut self.outbox_entries {
            match entry {
                OutboxEntry::GroupFile {
                    transfer_id: t,
                    members,
                    ..
                }
                | OutboxEntry::GroupVoice {
                    transfer_id: t,
                    members,
                    ..
                } => {
                    let matches = t.eq_ignore_ascii_case(&hex)
                        || transfer_id_from_hex(t).is_some_and(|base| {
                            per_peer_voice_transfer_id(&base, peer) == *transfer_id
                        });
                    if matches {
                        let n = members.len();
                        members.retain(|m| m != &peer_str);
                        changed |= members.len() != n;
                    }
                }
                _ => {}
            }
        }
        self.outbox_entries.retain(|e| match e {
            OutboxEntry::GroupFile { members, .. } | OutboxEntry::GroupVoice { members, .. } => {
                !members.is_empty()
            }
            _ => true,
        });
        if changed || self.outbox_entries.len() != before {
            self.persist_outbox();
        }
    }

    fn remove_outbox_direct(&mut self, peer: &str, message_id: &str) {
        let before = self.outbox_entries.len();
        // DirectVoice НЕ снимаем по MessageDelivered (квитанции на JSON-метаданные):
        // голосовое снимает только drop_mailed_attach после реальной доставки WAV (VoiceAck/FileComplete).
        self.outbox_entries.retain(|e| {
            !matches!(
                e,
                OutboxEntry::DirectMessage { peer: p, message_id: id, .. }
                    if p == peer && id == message_id
            )
        });
        if self.outbox_entries.len() != before {
            self.persist_outbox();
        }
    }

    fn complete_pending_send(&mut self, peer: PeerId, message_id: &str) {
        self.pending_sends
            .retain(|p| !(p.peer == peer && p.message_id == message_id));
        self.remove_outbox_direct(&peer.to_string(), message_id);
        self.note_group_message_delivered(peer, message_id);
    }

    fn note_group_message_delivered(&mut self, peer: PeerId, message_id: &str) {
        let peer_str = peer.to_string();
        let local = self.local_peer_id.map(|p| p.to_string());
        let mut empty = false;
        for e in &mut self.outbox_entries {
            if let OutboxEntry::GroupMessage {
                message_id: id,
                members,
                ..
            } = e
            {
                if id != message_id {
                    continue;
                }
                members.retain(|m| m != &peer_str);
                empty = members
                    .iter()
                    .all(|m| local.as_ref().is_some_and(|me| m == me) || m.is_empty());
            }
        }
        if empty {
            self.outbox_entries.retain(|e| {
                !matches!(
                    e,
                    OutboxEntry::GroupMessage { message_id: id, .. } if id == message_id
                )
            });
            self.persist_outbox();
        }
    }

    fn note_group_file_delivered(&mut self, peer: PeerId, transfer_id: &[u8; 16]) {
        for item in &mut self.pending_group_files {
            let peer_tid = per_peer_voice_transfer_id(&item.transfer_id, peer);
            if peer_tid == *transfer_id || item.transfer_id == *transfer_id {
                item.members.retain(|p| *p != peer);
            }
        }
        self.pending_group_files.retain(|p| {
            p.members
                .iter()
                .any(|m| self.local_peer_id != Some(*m))
        });
    }

    fn build_offline_publish_items(&self) -> Vec<OfflineOutboxItem> {
        let Some(me) = self.local_peer_id else {
            return Vec::new();
        };
        let mut items = Vec::new();
        for entry in &self.outbox_entries {
            match entry {
                OutboxEntry::DirectMessage {
                    peer,
                    message_id,
                    text,
                } => {
                    let Ok(recipient) = peer.parse::<PeerId>() else {
                        continue;
                    };
                    let msg = ChatMessage {
                        id: message_id.clone(),
                        sender_id: me.to_string(),
                        sender_name: self.local_nickname.clone(),
                        recipient_id: Some(peer.clone()),
                        text: text.clone(),
                        timestamp: chrono::Local::now().format("%H:%M").to_string(),
                        delivery: OutgoingDeliveryStatus::Pending,
                        voice: None,
                        file: None,
            group_id: None,
                    };
                    if let Ok(payload) = serde_json::to_vec(&msg) {
                        items.push(OfflineOutboxItem {
                            recipient,
                            message_id: message_id.clone(),
                            kind: "dm".into(),
                            payload,
                        });
                    }
                }
                OutboxEntry::GroupMessage {
                    group_id,
                    message_id,
                    text,
                    members,
                } => {
                    for peer_str in members {
                        let Ok(recipient) = peer_str.parse::<PeerId>() else {
                            continue;
                        };
                        if recipient == me {
                            continue;
                        }
                        let msg = ChatMessage {
                            id: message_id.clone(),
                            sender_id: me.to_string(),
                            sender_name: self.local_nickname.clone(),
                            recipient_id: None,
                            text: text.clone(),
                            timestamp: chrono::Local::now().format("%H:%M").to_string(),
                            delivery: OutgoingDeliveryStatus::Pending,
                            voice: None,
                            file: None,
            group_id: Some(group_id.clone()),
                        };
                        if let Ok(payload) = serde_json::to_vec(&msg) {
                            items.push(OfflineOutboxItem {
                                recipient,
                                message_id: format!("{message_id}:{peer_str}"),
                                kind: "group".into(),
                                payload,
                            });
                        }
                    }
                }
                OutboxEntry::GroupSync {
                    group_id,
                    group_name,
                    creator_id,
                    members,
                    recipient,
                    version,
                } => {
                    let Ok(pid) = recipient.parse::<PeerId>() else {
                        continue;
                    };
                    if pid == me {
                        continue;
                    }
                    if let Some(payload) = build_group_sync_json(
                        self.identity_key.as_ref(),
                        group_id,
                        group_name,
                        creator_id,
                        *version,
                        members,
                        self.groups.get(group_id).is_some_and(|g| g.mls),
                    ) {
                        items.push(OfflineOutboxItem {
                            recipient: pid,
                            message_id: format!("gsync:{group_id}:{recipient}"),
                            kind: "group_sync".into(),
                            payload,
                        });
                    }
                }
                other => self.append_offline_attach(&mut items, me, other),
            }
        }
        // Текстовые/управляющие письма (dm/group/group_sync) всегда идут раньше
        // тяжёлых чанков файлов и голосовых, чтобы чат не стоял за 100 чанками.
        items.sort_by_key(|it| {
            matches!(
                it.kind.as_str(),
                crate::offline_mail::OFFLINE_VOICE_CHUNK_KIND
                    | crate::offline_mail::OFFLINE_FILE_CHUNK_KIND
            )
        });
        items
    }

    fn append_offline_attach(
        &self,
        items: &mut Vec<OfflineOutboxItem>,
        me: PeerId,
        entry: &OutboxEntry,
    ) {
        match entry {
            OutboxEntry::DirectVoice {
                peer,
                message_id,
                transfer_id,
                duration_secs,
                voice_path,
            } => {
                let Ok(recipient) = peer.parse::<PeerId>() else {
                    return;
                };
                let Some(tid) = transfer_id_from_hex(transfer_id) else {
                    return;
                };
                let Ok(bytes) = std::fs::read(voice_path) else {
                    return;
                };
                let bytes = crate::wire_compress::pack_voice(&bytes);
                if !crate::offline_attach::push_offline_chunks(items, recipient, &tid, &bytes, true)
                {
                    return;
                }
                let msg = ChatMessage {
                    id: message_id.clone(),
                    sender_id: me.to_string(),
                    sender_name: self.local_nickname.clone(),
                    recipient_id: Some(peer.clone()),
                    text: String::new(),
                    timestamp: chrono::Local::now().format("%H:%M").to_string(),
                    delivery: OutgoingDeliveryStatus::Pending,
                    voice: Some(crate::protocol::VoiceMeta {
                        transfer_id: transfer_id.clone(),
                        duration_secs: *duration_secs,
                    }),
                    file: None,
                    group_id: None,
                };
                if let Ok(payload) = serde_json::to_vec(&msg) {
                    items.push(OfflineOutboxItem {
                        recipient,
                        message_id: message_id.clone(),
                        kind: "dm".into(),
                        payload,
                    });
                }
            }
            OutboxEntry::GroupVoice {
                group_id,
                message_id,
                transfer_id,
                duration_secs,
                voice_path,
                members,
            } => {
                let Ok(bytes) = std::fs::read(voice_path) else {
                    return;
                };
                let bytes = crate::wire_compress::pack_voice(&bytes);
                let Some(base) = transfer_id_from_hex(transfer_id) else {
                    return;
                };
                for peer_str in members {
                    let Ok(recipient) = peer_str.parse::<PeerId>() else {
                        continue;
                    };
                    if recipient == me {
                        continue;
                    }
                    let peer_tid = per_peer_voice_transfer_id(&base, recipient);
                    if !crate::offline_attach::push_offline_chunks(
                        items, recipient, &peer_tid, &bytes, true,
                    ) {
                        continue;
                    }
                    let msg = ChatMessage {
                        id: message_id.clone(),
                        sender_id: me.to_string(),
                        sender_name: self.local_nickname.clone(),
                        recipient_id: None,
                        text: String::new(),
                        timestamp: chrono::Local::now().format("%H:%M").to_string(),
                        delivery: OutgoingDeliveryStatus::Pending,
                        voice: Some(crate::protocol::VoiceMeta {
                            transfer_id: transfer_id_to_hex(&peer_tid),
                            duration_secs: *duration_secs,
                        }),
                        file: None,
                        group_id: Some(group_id.clone()),
                    };
                    if let Ok(payload) = serde_json::to_vec(&msg) {
                        items.push(OfflineOutboxItem {
                            recipient,
                            message_id: format!("{message_id}:{peer_str}"),
                            kind: "group".into(),
                            payload,
                        });
                    }
                }
            }
            OutboxEntry::DirectFile {
                peer,
                message_id,
                transfer_id,
                filename,
                path,
            } => {
                let Ok(recipient) = peer.parse::<PeerId>() else {
                    return;
                };
                let Some(tid) = transfer_id_from_hex(transfer_id) else {
                    return;
                };
                let key = self.file_cache_key().ok();
                let Some(plain) =
                    crate::offline_attach::load_offline_file(path, filename, key.as_ref())
                else {
                    return;
                };
                if !crate::offline_attach::push_offline_chunks(
                    items, recipient, &tid, &plain, false,
                ) {
                    return;
                }
                if let Ok(payload) = serde_json::to_vec(&self.file_mail(
                    message_id,
                    Some(peer.clone()),
                    None,
                    transfer_id,
                    filename,
                    &plain,
                )) {
                    items.push(OfflineOutboxItem {
                        recipient,
                        message_id: message_id.clone(),
                        kind: "dm".into(),
                        payload,
                    });
                }
            }
            OutboxEntry::GroupFile {
                group_id,
                message_id,
                transfer_id,
                filename,
                path,
                members,
            } => {
                let Some(base) = transfer_id_from_hex(transfer_id) else {
                    return;
                };
                let key = self.file_cache_key().ok();
                let Some(plain) =
                    crate::offline_attach::load_offline_file(path, filename, key.as_ref())
                else {
                    return;
                };
                for peer_str in members {
                    let Ok(recipient) = peer_str.parse::<PeerId>() else {
                        continue;
                    };
                    if recipient == me {
                        continue;
                    }
                    let peer_tid = per_peer_voice_transfer_id(&base, recipient);
                    if !crate::offline_attach::push_offline_chunks(
                        items, recipient, &peer_tid, &plain, false,
                    ) {
                        continue;
                    }
                    let peer_hex = transfer_id_to_hex(&peer_tid);
                    if let Ok(payload) = serde_json::to_vec(&self.file_mail(
                        message_id,
                        None,
                        Some(group_id.clone()),
                        &peer_hex,
                        filename,
                        &plain,
                    )) {
                        items.push(OfflineOutboxItem {
                            recipient,
                            message_id: format!("{message_id}:{peer_str}"),
                            kind: "group".into(),
                            payload,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    fn file_mail(
        &self,
        message_id: &str,
        recipient_id: Option<String>,
        group_id: Option<String>,
        transfer_id: &str,
        filename: &str,
        plain: &[u8],
    ) -> ChatMessage {
        ChatMessage {
            id: message_id.to_string(),
            sender_id: self
                .local_peer_id
                .map(|p| p.to_string())
                .unwrap_or_default(),
            sender_name: self.local_nickname.clone(),
            recipient_id,
            text: String::new(),
            timestamp: chrono::Local::now().format("%H:%M").to_string(),
            delivery: OutgoingDeliveryStatus::Pending,
            voice: None,
            file: Some(FileMeta {
                transfer_id: transfer_id.to_string(),
                filename: filename.to_string(),
                size: plain.len() as u64,
                local_path: None,
                sha256: crate::offline_attach::blake_hex(plain),
            }),
            group_id,
        }
    }

    fn track_pending_offline_env(&mut self, tid: &str, env_id: &str) {
        let entry = self
            .pending_offline_env_ids
            .entry(tid.to_ascii_lowercase())
            .or_default();
        if !entry.iter().any(|id| id == env_id) {
            entry.push(env_id.to_string());
        }
    }

    fn commit_offline_env_ids(&mut self, tid: &str) {
        if let Some(ids) = self.pending_offline_env_ids.remove(&tid.to_ascii_lowercase()) {
            self.offline_mail_processed.extend(ids);
        }
    }

    fn note_offline_chunk(
        &mut self,
        voice: bool,
        plaintext: &[u8],
        env_id: &str,
    ) -> (bool, bool, Option<(usize, u32)>) {
        let decoded = crate::offline_mail::decode_voice_chunk_payload(plaintext);
        let chunk_tid = decoded.as_ref().map(|c| transfer_id_to_hex(&c.transfer_id));
        let step = if voice {
            crate::offline_attach::absorb_chunk(&mut self.pending_offline_voice, plaintext)
        } else {
            crate::offline_attach::absorb_chunk(&mut self.pending_offline_files, plaintext)
        };
        if step.is_some() {
            if let Some(ref tid) = chunk_tid {
                self.track_pending_offline_env(tid, env_id);
            }
        }
        match step {
            Some(Some((tid, bytes))) => {
                if voice {
                    self.held_offline_voice.insert(tid.clone(), bytes);
                } else {
                    self.held_offline_files.insert(tid.clone(), bytes);
                }
                let completed = self.release_offline_meta(&tid, voice);
                (true, completed, None)
            }
            Some(None) => {
                let progress = chunk_tid.as_deref().and_then(|tid| {
                    let bins = if voice {
                        &self.pending_offline_voice
                    } else {
                        &self.pending_offline_files
                    };
                    bins.get(tid).map(|b| (b.chunks.len(), b.total))
                });
                (true, false, progress)
            }
            None => (false, false, None),
        }
    }

    fn note_offline_meta(&mut self, msg: ChatMessage, env_id: &str) -> (bool, bool) {
        if msg
            .voice
            .as_ref()
            .is_some_and(|v| v.duration_secs > crate::voice::MAX_VOICE_DURATION_SECS)
        {
            return (false, false);
        }
        let voice = msg.voice.is_some();
        let Some(tid) = msg
            .voice
            .as_ref()
            .map(|v| v.transfer_id.to_ascii_lowercase())
            .or_else(|| {
                msg.file
                    .as_ref()
                    .map(|f| f.transfer_id.to_ascii_lowercase())
            })
        else {
            return (false, false);
        };
        self.track_pending_offline_env(&tid, env_id);
        let held = if voice {
            self.held_offline_voice.contains_key(&tid)
        } else {
            self.held_offline_files.contains_key(&tid)
        };
        if held && self.finish_offline_meta(msg.clone()) {
            return (true, true);
        }
        if voice {
            if !self.pending_incoming_voice.iter().any(|m| m.id == msg.id) {
                self.pending_incoming_voice.push(msg);
            }
        } else if !self.pending_incoming_files.iter().any(|m| m.id == msg.id) {
            self.pending_incoming_files.push(msg);
        }
        (true, false)
    }

    fn release_offline_meta(&mut self, tid: &str, voice: bool) -> bool {
        let ready: Vec<ChatMessage> = if voice {
            self.pending_incoming_voice
                .iter()
                .filter(|m| {
                    m.voice
                        .as_ref()
                        .is_some_and(|v| v.transfer_id.eq_ignore_ascii_case(tid))
                })
                .cloned()
                .collect()
        } else {
            self.pending_incoming_files
                .iter()
                .filter(|m| {
                    m.file
                        .as_ref()
                        .is_some_and(|f| f.transfer_id.eq_ignore_ascii_case(tid))
                })
                .cloned()
                .collect()
        };
        let mut done = Vec::new();
        for msg in ready {
            if self.finish_offline_meta(msg.clone()) {
                done.push(msg.id);
            }
        }
        let completed_any = !done.is_empty();
        if voice {
            self.pending_incoming_voice
                .retain(|m| !done.iter().any(|id| id == &m.id));
        } else {
            self.pending_incoming_files
                .retain(|m| !done.iter().any(|id| id == &m.id));
        }
        completed_any
    }

    fn finish_offline_meta(&mut self, mut msg: ChatMessage) -> bool {
        if let Some(voice) = msg.voice.clone() {
            let tid = voice.transfer_id.to_ascii_lowercase();
            let Some(bytes) = self.held_offline_voice.get(&tid).cloned() else {
                return false;
            };
            let Ok(bytes) = crate::wire_compress::unpack(&bytes) else {
                self.held_offline_voice.remove(&tid);
                return true;
            };
            let Some(raw) = transfer_id_from_hex(&tid) else {
                return true;
            };
            let dest = file_transfer::voice_dir_absolute().join(file_transfer::voice_filename(&raw));
            if std::fs::write(&dest, &bytes).is_err() {
                return false;
            }
            self.held_offline_voice.remove(&tid);
            self.commit_offline_env_ids(&tid);
            self.register_voice_path(&tid, dest.display().to_string());
            if msg.group_id.is_none() {
                if let Ok(pid) = msg.sender_id.parse::<PeerId>() {
                    if self.local_peer_id != Some(pid) {
                        self.note_inbound_peer(pid, &msg.sender_name);
                    }
                }
            }
            self.insert_offline_chat(msg);
            return true;
        }
        let Some(file) = msg.file.clone() else {
            return true;
        };
        let tid = file.transfer_id.to_ascii_lowercase();
        let Some(packed) = self.held_offline_files.get(&tid).cloned() else {
            return false;
        };
        let got = crate::offline_attach::blake_hex(&packed);
        if file.sha256.is_empty()
            || !file.sha256.eq_ignore_ascii_case(&got)
            || file.size != packed.len() as u64
        {
            self.held_offline_files.remove(&tid);
            self.pending_offline_env_ids.remove(&tid);
            return true;
        }
        let Ok(bytes) = crate::wire_compress::unpack(&packed) else {
            self.held_offline_files.remove(&tid);
            self.pending_offline_env_ids.remove(&tid);
            return true;
        };
        let dest =
            file_transfer::unique_download_path(&file_transfer::safe_filename(&file.filename));
        if std::fs::write(&dest, &bytes).is_err() {
            return false;
        }
        self.held_offline_files.remove(&tid);
        self.commit_offline_env_ids(&tid);
        let path = dest.display().to_string();
        if let Some(ref mut f) = msg.file {
            f.size = bytes.len() as u64;
            f.local_path = Some(path.clone());
        }
        if msg.group_id.is_none() {
            if let Ok(pid) = msg.sender_id.parse::<PeerId>() {
                if self.local_peer_id != Some(pid) {
                    self.note_inbound_peer(pid, &msg.sender_name);
                }
            }
        }
        self.register_file_path(&tid, path.clone());
        self.insert_offline_chat(msg);
        self.bind_file_local_path(&tid, &path);
        true
    }

    fn insert_offline_chat(&mut self, msg: ChatMessage) {
        if self.messages.is_deleted(&msg.id) {
            return;
        }
        let chat_id = msg
            .group_id
            .as_ref()
            .map(|id| group_thread_key(id))
            .or_else(|| {
                let local = self.local_peer_id.map(|p| p.to_string())?;
                if msg.sender_id == local {
                    msg.recipient_id.clone()
                } else {
                    Some(msg.sender_id.clone())
                }
            })
            .unwrap_or_else(|| msg.sender_id.clone());
        let mut map = self.messages.lock();
        let list = map.entry(chat_id).or_default();
        if list.iter().any(|m| m.id == msg.id) {
            return;
        }
        list.push(msg);
        drop(map);
        self.messages.mark_dirty();
        self.persist_journal();
    }

    fn publish_outbox_to_dht(&mut self) {
        self.last_outbox_publish_at = Some(Instant::now());
        let items = self.build_offline_publish_items();
        if items.is_empty() {
            return;
        }
        if let Some(tx) = &self.command_tx {
            if let Err(e) = tx.try_send(UICommand::PublishOfflineOutbox {
                items,
                ack: None,
            }) {
                warn!("VOID: PublishOfflineOutbox queue full/closed: {e}");
            }
        }
    }

    fn publish_outbox_throttled(&mut self) {
        const COOLDOWN: Duration = Duration::from_secs(5);
        if self
            .last_outbox_publish_at
            .is_some_and(|t| t.elapsed() < COOLDOWN)
        {
            return;
        }
        self.publish_outbox_to_dht();
    }

    fn ensure_peer_routed(&self, peer: PeerId) {
        let Some(tx) = &self.command_tx else {
            return;
        };
        let _ = tx.try_send(UICommand::EnsureChatSession(peer));
        let _ = tx.try_send(UICommand::SearchPeer(peer));
        if let Some(addrs) = self.contact_addrs.get(&peer) {
            if !addrs.is_empty() {
                let _ = tx.try_send(UICommand::DialPeer(peer, addrs.clone()));
            }
        }
    }

    fn watch_all_contacts(&self) {
        let Some(tx) = &self.command_tx else {
            return;
        };
        let peers: Vec<PeerId> = self.known_peers.keys().copied().collect();
        if !peers.is_empty() {
            let _ = tx.try_send(UICommand::WatchContacts(peers));
        }
    }

    /// Входящий DM без контакта в книге — иначе чат есть в journal, но не в UI,
    /// и нет Watch/Dial к отправителю (кажется, что «нужны взаимные контакты»).
    fn note_inbound_peer(&mut self, peer: PeerId, display_name: &str) {
        let name = {
            let t = display_name.trim();
            if t.is_empty() {
                peer.to_string().chars().take(12).collect()
            } else {
                t.to_string()
            }
        };
        let is_new = !self.known_peers.contains_key(&peer);
        if is_new {
            self.known_peers.insert(peer, name);
            self.persist_vault();
            self.add_status(format!(
                "Контакт добавлен из входящего: {}…",
                &peer.to_string()[..12.min(peer.to_string().len())]
            ));
        }
        self.ensure_peer_routed(peer);
        if let Some(tx) = &self.command_tx {
            let _ = tx.try_send(UICommand::WatchContacts(vec![peer]));
            let _ = tx.try_send(UICommand::EnsureChatSession(peer));
        }
    }

    fn register_voice_path(&mut self, transfer_id_hex: &str, path: String) {
        let tid = transfer_id_hex.to_ascii_lowercase();
        if std::path::Path::new(&path).is_file() {
            self.voice_audio_paths.insert(tid, path);
        }
    }

    fn register_file_path(&mut self, transfer_id_hex: &str, path: String) {
        let tid = transfer_id_hex.to_ascii_lowercase();
        self.expecting_files.remove(&tid);
        if path.trim().is_empty() {
            return;
        }
        self.file_paths.insert(tid, path);
    }

    fn lookup_file_path(&self, transfer_id_hex: &str) -> Option<String> {
        let tid = transfer_id_hex.to_ascii_lowercase();
        self.file_paths
            .get(&tid)
            .cloned()
            .filter(|p| std::path::Path::new(p).is_file())
    }

    fn bind_file_local_path(&mut self, tid_hex: &str, path: &str) {
        if path.trim().is_empty() {
            return;
        }
        self.register_file_path(tid_hex, path.to_string());
        let tid = tid_hex.to_ascii_lowercase();
        let mut dirty = false;
        {
            let mut map = self.messages.lock();
            for msgs in map.values_mut() {
                for m in msgs {
                    if let Some(ref mut f) = m.file {
                        if f.transfer_id.eq_ignore_ascii_case(&tid)
                            && f.local_path.as_deref() != Some(path)
                        {
                            f.local_path = Some(path.to_string());
                            dirty = true;
                        }
                    }
                }
            }
        }
        if dirty {
            self.messages.mark_dirty();
            self.persist_journal();
        }
    }

    fn find_downloaded_file(filename: &str) -> Option<String> {
        if filename.is_empty() {
            return None;
        }
        for dir in file_transfer::file_search_dirs() {
            let p = dir.join(filename);
            if p.is_file() {
                return Some(p.display().to_string());
            }
        }
        None
    }

    fn resolve_file_state(&mut self, f: &FileMeta, _outgoing: bool) -> (Option<String>, bool) {
        let tid = f.transfer_id.to_ascii_lowercase();
        if let Some(p) = f
            .local_path
            .as_ref()
            .filter(|p| std::path::Path::new(p).is_file())
        {
            return (Some(p.clone()), false);
        }
        if let Some(p) = self.lookup_file_path(&tid) {
            return (Some(p), false);
        }
        let cached = file_transfer::cache_path_for(&tid, &f.filename);
        if cached.is_file() {
            let s = cached.display().to_string();
            self.bind_file_local_path(&tid, &s);
            return (Some(s), false);
        }
        let legacy = file_transfer::legacy_cache_path(&tid, &f.filename);
        if legacy.is_file() {
            let s = legacy.display().to_string();
            self.bind_file_local_path(&tid, &s);
            return (Some(s), false);
        }
        if self.expecting_files.contains(&tid) {
            return (None, false);
        }
        if let Some(found) = Self::find_downloaded_file(&f.filename) {
            self.bind_file_local_path(&tid, &found);
            return (Some(found), false);
        }
        (None, true)
    }

    fn file_cache_key(&self) -> Result<[u8; 32], String> {
        self.vault_master_key
            .as_ref()
            .map(|k| file_transfer::derive_file_cache_key(k))
            .ok_or_else(|| "Сначала разблокируйте vault".into())
    }

    fn public_name_for_path(&self, path: &str) -> String {
        let from_journal = {
            let map = self.messages.lock();
            map.values().flatten().find_map(|m| {
                m.file.as_ref().and_then(|f| {
                    f.local_path
                        .as_deref()
                        .filter(|p| *p == path)
                        .map(|_| f.filename.clone())
                })
            })
        };
        file_transfer::offer_filename(path, from_journal.as_deref().unwrap_or(""))
    }

    fn public_name_for_transfer(&self, tid_hex: &str, path: &str) -> String {
        let from_journal = {
            let map = self.messages.lock();
            map.values().flatten().find_map(|m| {
                m.file.as_ref().and_then(|f| {
                    f.transfer_id
                        .eq_ignore_ascii_case(tid_hex)
                        .then(|| f.filename.clone())
                })
            })
        };
        file_transfer::offer_filename(path, from_journal.as_deref().unwrap_or(""))
    }

    fn repair_file_public_name(&mut self, tid_hex: &str, filename: &str) {
        if file_transfer::is_cache_blob_filename(filename) || filename.trim().is_empty() {
            return;
        }
        let tid = tid_hex.to_ascii_lowercase();
        let mut dirty = false;
        {
            let mut map = self.messages.lock();
            for msgs in map.values_mut() {
                for m in msgs {
                    if let Some(ref mut f) = m.file {
                        if f.transfer_id.eq_ignore_ascii_case(&tid)
                            && (file_transfer::is_cache_blob_filename(&f.filename)
                                || f.filename == "file"
                                || f.filename == "Файл")
                        {
                            f.filename = filename.to_string();
                            dirty = true;
                        }
                    }
                }
            }
        }
        if dirty {
            self.messages.mark_dirty();
            self.persist_journal();
        }
    }

    fn unlink_cached_files(&mut self, msgs: &[ChatMessage]) {
        for m in msgs {
            if let Some(f) = &m.file {
                let tid = f.transfer_id.to_ascii_lowercase();
                self.file_paths.remove(&tid);
                self.expecting_files.remove(&tid);
                if let Some(p) = &f.local_path {
                    file_transfer::delete_cached_file(std::path::Path::new(p));
                }
                file_transfer::delete_cached_file(&file_transfer::cache_path_for(
                    &tid,
                    &f.filename,
                ));
                file_transfer::delete_cached_file(&file_transfer::legacy_cache_path(
                    &tid,
                    &f.filename,
                ));
            }
        }
    }

    fn find_resend_path(&self, requested: &[u8; 16], from: PeerId) -> Option<String> {
        let req_hex = transfer_id_to_hex(requested);
        if let Some(p) = self.lookup_file_path(&req_hex) {
            return Some(p);
        }
        let local = self.local_peer_id?;
        let cands: Vec<(String, Option<String>)> = {
            let map = self.messages.lock();
            map.values()
                .flatten()
                .filter_map(|m| {
                    m.file
                        .as_ref()
                        .map(|f| (f.transfer_id.clone(), f.local_path.clone()))
                })
                .collect()
        };
        for (tid_hex, local_path) in cands {
            let path = local_path
                .filter(|p| std::path::Path::new(p).is_file())
                .or_else(|| self.lookup_file_path(&tid_hex));
            let Some(path) = path else {
                continue;
            };
            if tid_hex.eq_ignore_ascii_case(&req_hex) {
                return Some(path);
            }
            let Some(stored) = transfer_id_from_hex(&tid_hex) else {
                continue;
            };
            if per_peer_voice_transfer_id(&stored, from) == *requested {
                return Some(path);
            }
            if per_peer_voice_transfer_id(requested, local) == stored {
                return Some(path);
            }
        }
        None
    }

    fn file_message_exists(&self, tid_hex: &str) -> bool {
        let tid = tid_hex.to_ascii_lowercase();
        let map = self.messages.lock();
        map.values().any(|msgs| {
            msgs.iter().any(|m| {
                m.file
                    .as_ref()
                    .is_some_and(|f| f.transfer_id.eq_ignore_ascii_case(&tid))
            })
        })
    }

    fn ensure_file_chat_message(
        &mut self,
        peer: PeerId,
        tid_hex: &str,
        filename: &str,
        size: u64,
        is_outgoing: bool,
    ) {
        if self.file_message_exists(tid_hex) || is_outgoing {
            return;
        }
        let chat = peer.to_string();
        let msg = ChatMessage {
            id: new_message_id(),
            sender_id: peer.to_string(),
            sender_name: self
                .known_peers
                .get(&peer)
                .cloned()
                .unwrap_or_else(|| peer.to_string().chars().take(12).collect()),
            recipient_id: self.local_peer_id.map(|p| p.to_string()),
            text: String::new(),
            timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
            delivery: OutgoingDeliveryStatus::Delivered,
            voice: None,
            file: Some(FileMeta {
                transfer_id: tid_hex.to_ascii_lowercase(),
                filename: filename.to_string(),
                size: size.max(1),
                local_path: None,
                sha256: String::new(),
            }),
            group_id: None,
        };
        self.messages.lock().entry(chat).or_default().push(msg);
        self.messages.mark_dirty();
        self.persist_journal();
    }

    fn voice_file_allowed(&self, path: &Path) -> bool {
        let Ok(canon) = std::fs::canonicalize(path) else {
            return false;
        };
        let name = canon
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !file_transfer::is_voice_filename(name) {
            return false;
        }
        for dir in file_transfer::voice_search_dirs() {
            if let Ok(d) = std::fs::canonicalize(&dir) {
                if canon.starts_with(&d) {
                    return true;
                }
            }
        }
        if let Ok(tmp) = std::fs::canonicalize(std::env::temp_dir()) {
            if canon.starts_with(tmp) {
                return true;
            }
        }
        if let Some(p) = &self.voice_preview_path {
            if std::fs::canonicalize(p).ok().as_ref() == Some(&canon) {
                return true;
            }
        }
        self.voice_audio_paths
            .values()
            .any(|p| std::fs::canonicalize(p).ok().as_ref() == Some(&canon))
    }

    fn lookup_voice_path(&self, transfer_id_hex: &str) -> Option<String> {
        let tid = transfer_id_hex.to_ascii_lowercase();
        if let Some(p) = self.voice_audio_paths.get(&tid) {
            if std::path::Path::new(p).is_file() {
                return Some(p.clone());
            }
        }
        for pending in &self.pending_voice_sends {
            let hex: String = pending
                .transfer_id
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if hex == tid {
                let path = std::path::PathBuf::from(&pending.path);
                if path.is_file() {
                    return Some(path.display().to_string());
                }
            }
        }
        let name = format!(
            "{}{}.wav",
            file_transfer::VOICE_FILENAME_PREFIX,
            tid
        );
        let prefix = format!("{}{}", file_transfer::VOICE_FILENAME_PREFIX, tid);
        for dir in file_transfer::voice_search_dirs() {
            let direct = dir.join(&name);
            if direct.is_file() {
                return Some(direct.display().to_string());
            }
            if let Ok(entries) = std::fs::read_dir(&dir) {
                for entry in entries.flatten() {
                    let fname = entry.file_name().to_string_lossy().into_owned();
                    if fname.starts_with(&prefix) && fname.ends_with(".wav") && entry.path().is_file()
                    {
                        return Some(entry.path().display().to_string());
                    }
                }
            }
        }
        None
    }

    fn stage_outgoing_voice_wav(&mut self, transfer_id: &[u8; 16], src: &std::path::Path) -> String {
        match file_transfer::stage_voice_wav(src, transfer_id) {
            Ok(dest) => {
                let path = dest.display().to_string();
                let tid = transfer_id
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                self.register_voice_path(&tid, path.clone());
                path
            }
            Err(e) => {
                warn!("VOID: stage voice wav: {e}");
                src.display().to_string()
            }
        }
    }

    /// После успешного file/E2EE — сразу ретраим текст этому пиру (не ждём backoff).
    fn kick_pending_for_peer(&mut self, peer: PeerId) {
        let nick = self.local_nickname.clone();
        let due: Vec<(String, String)> = self
            .pending_sends
            .iter_mut()
            .filter(|p| p.peer == peer)
            .map(|p| {
                p.awaiting_session = false;
                p.dht_kicked = false;
                p.dht_kicked_at = None;
                p.last_send_at = Instant::now();
                p.attempts = p.attempts.saturating_add(1);
                (p.text.clone(), p.message_id.clone())
            })
            .collect();
        if due.is_empty() {
            return;
        }
        if let Some(tx) = &self.command_tx {
            let _ = tx.try_send(UICommand::EnsureChatSession(peer));
            for (text, message_id) in due {
                let _ = tx.try_send(UICommand::SendMessage {
                    sender_name: nick.clone(),
                    text,
                    recipient: Some(peer),
                    message_id: Some(message_id),
                    is_retry: true,
                });
            }
        }
    }

    fn kick_pending_group_for_peer(&mut self, peer: PeerId) {
        if self.local_peer_id == Some(peer) {
            return;
        }
        let nick = self.local_nickname.clone();
        let local = self.local_peer_id;
        let peer_str = peer.to_string();
        let msgs: Vec<(String, String, String, Vec<PeerId>)> = self
            .outbox_entries
            .iter()
            .filter_map(|e| {
                let OutboxEntry::GroupMessage {
                    group_id,
                    message_id,
                    text,
                    members,
                } = e
                else {
                    return None;
                };
                if self.left_groups.contains(group_id) {
                    return None;
                }
                if !members.iter().any(|m| m == &peer_str) {
                    return None;
                }
                let pids: Vec<PeerId> = members
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .filter(|p| Some(*p) != local)
                    .collect();
                if pids.is_empty() {
                    return None;
                }
                Some((
                    group_id.clone(),
                    message_id.clone(),
                    text.clone(),
                    pids,
                ))
            })
            .collect();
        let files: Vec<PendingGroupFile> = self
            .pending_group_files
            .iter()
            .filter(|p| p.members.contains(&peer) && !self.left_groups.contains(&p.group_id))
            .cloned()
            .collect();
        if msgs.is_empty() && files.is_empty() {
            return;
        }
        self.ensure_peer_routed(peer);
        if let Some(tx) = &self.command_tx {
            for (group_id, message_id, text, members) in msgs {
                let _ = tx.try_send(UICommand::SendGroupMessage {
                    sender_name: nick.clone(),
                    text,
                    group_id,
                    members,
                    message_id: Some(message_id),
                    is_retry: true,
                    voice_path: None,
                    voice_duration_secs: 0.0,
                    voice_transfer_id: None,
                    voice_only_members: Vec::new(),
                });
            }
            for item in files {
                let _ = tx.try_send(UICommand::SendGroupFile {
                    sender_name: nick.clone(),
                    group_id: item.group_id,
                    members: item.members,
                    path: item.path,
                    message_id: item.message_id,
                    transfer_id: item.transfer_id,
                    is_retry: true,
                    filename: item.filename,
                });
            }
        }
    }

    fn push_pending_send(&mut self, peer: PeerId, text: String, message_id: String) {
        if self
            .pending_sends
            .iter()
            .any(|p| p.peer == peer && p.message_id == message_id)
        {
            return;
        }
        self.pending_sends.push(PendingSend {
            peer,
            text,
            message_id,
            last_send_at: Instant::now(),
            dht_kicked: false,
            dht_kicked_at: None,
            attempts: 0,
            awaiting_session: false,
        });
    }

    fn reload_local_prekeys(&mut self) -> bool {
        let Some(ref kp) = self.identity_key else {
            return false;
        };
        let Some(pre) = crate::offline_mail::load_local_prekeys(
            kp,
            &crate::paths::data_file(crate::offline_mail::PREKEY_FILE),
        ) else {
            return false;
        };
        self.offline_prekey_secrets = pre.secrets;
        self.offline_kem_dks = pre.kem_dks;
        self.offline_opks = pre.opk_secrets;
        self.spent_opk = pre.spent_opk;
        true
    }

    fn ingest_offline_mailbox(&mut self, envelopes: Vec<crate::offline_mail::OfflineEnvelope>) {
        let total = envelopes.len();
        let mut skipped_dup = 0usize;
        let mut opened = 0usize;
        let mut any = false;
        let mut pending_changed = false;
        let mut chunk_progress: Option<(usize, u32, bool)> = None;
        let processed_before = self.offline_mail_processed.len();
        let mut inbound: Vec<(PeerId, String)> = Vec::new();
        let mut group_syncs: Vec<(
            PeerId,
            String,
            String,
            String,
            Vec<GroupMember>,
            u64,
            Vec<u8>,
            Vec<u8>,
            bool,
        )> = Vec::new();
        let mut reloaded_prekeys = false;
        {
            let Some(secret_owned) = self.local_static.clone() else {
                return;
            };
            let Some(local_pid) = self.local_peer_id else {
                return;
            };
            let identity = self.offline_identity.clone();
            for env in envelopes {
                if self.offline_mail_processed.contains(&env.message_id) {
                    skipped_dup += 1;
                    continue;
                }
                let mut open_attempt = {
                    let spk_secrets: Vec<&crypto::StaticSecret> =
                        self.offline_prekey_secrets.iter().collect();
                    let secrets: Vec<&crypto::StaticSecret> = identity
                        .iter()
                        .chain([&secret_owned])
                        .chain(spk_secrets.iter().copied())
                        .collect();
                    let kem_dks: Vec<&[u8]> =
                        self.offline_kem_dks.iter().map(|d| d.as_slice()).collect();
                    crate::offline_mail::open_with_opks(
                        &secrets,
                        &spk_secrets,
                        &self.offline_opks,
                        &self.spent_opk,
                        &local_pid,
                        &env,
                        &kem_dks,
                    )
                };
                // If network thread rotated SPK or replenished OPKs on disk while running,
                // reload offline_prekey.bin once and retry decryption before dropping.
                if open_attempt.is_err() && !reloaded_prekeys {
                    reloaded_prekeys = true;
                    if self.reload_local_prekeys() {
                        let spk_secrets: Vec<&crypto::StaticSecret> =
                            self.offline_prekey_secrets.iter().collect();
                        let secrets: Vec<&crypto::StaticSecret> = identity
                            .iter()
                            .chain([&secret_owned])
                            .chain(spk_secrets.iter().copied())
                            .collect();
                        let kem_dks: Vec<&[u8]> =
                            self.offline_kem_dks.iter().map(|d| d.as_slice()).collect();
                        open_attempt = crate::offline_mail::open_with_opks(
                            &secrets,
                            &spk_secrets,
                            &self.offline_opks,
                            &self.spent_opk,
                            &local_pid,
                            &env,
                            &kem_dks,
                        );
                    }
                }
                let crate::offline_mail::OpenedEnvelope {
                    sender: from,
                    message_id: mid,
                    kind,
                    body: plaintext,
                } = match open_attempt {
                    Ok(out) => {
                        if let Some(id) = out.spent_opk {
                            self.offline_opks.retain(|o| o.id != id);
                            self.spent_opk.push(id);
                            let _ = crate::offline_mail::consume_opk(
                                &crate::paths::data_file(crate::offline_mail::PREKEY_FILE),
                                &id,
                            );
                        }
                        out.mail
                    }
                    Err(e) => {
                        warn!(
                            "VOID: offline mail {} отброшен: {e}",
                            &env.message_id[..8.min(env.message_id.len())]
                        );
                        continue;
                    }
                };
                opened += 1;
                match kind.as_str() {
                    "dm" | "group" => {
                        let Ok(msg) = serde_json::from_slice::<ChatMessage>(&plaintext) else {
                            continue;
                        };
                        if msg.sender_id != from.to_string() {
                            warn!(
                                "VOID: offline mail {}: sender_id не совпадает с подписью — отброшен",
                                &mid[..8.min(mid.len())]
                            );
                            self.offline_mail_processed.insert(env.message_id);
                            continue;
                        }
                        if let Some(gid) = msg.group_id.as_ref() {
                            let local = self
                                .local_peer_id
                                .map(|p| p.to_string())
                                .unwrap_or_default();
                            let allowed = group::validate_group_id(gid)
                                && !self.left_groups.contains(gid)
                                && self.groups.get(gid).is_some_and(|gr| {
                                    group::member_may_post(gr, &local, &msg.sender_id)
                                });
                            if !allowed {
                                self.offline_mail_processed.insert(env.message_id);
                                continue;
                            }
                        }
                        if msg.voice.is_some() || msg.file.is_some() {
                            let (changed, completed) = self.note_offline_meta(msg, &env.message_id);
                            pending_changed |= changed;
                            any |= completed;
                            continue;
                        }
                        let chat_id = msg
                            .group_id
                            .as_ref()
                            .map(|id| group_thread_key(id))
                            .or_else(|| {
                                let local = self.local_peer_id.map(|p| p.to_string())?;
                                if msg.sender_id == local {
                                    msg.recipient_id.clone()
                                } else {
                                    Some(msg.sender_id.clone())
                                }
                            })
                            .unwrap_or_else(|| msg.sender_id.clone());
                        if !self.messages.is_deleted(&msg.id) {
                            let mut map = self.messages.lock();
                            let list = map.entry(chat_id).or_default();
                            if !list.iter().any(|m| m.id == msg.id) {
                                if msg.group_id.is_none() {
                                    if let Ok(pid) = msg.sender_id.parse::<PeerId>() {
                                        if self.local_peer_id != Some(pid) {
                                            inbound.push((pid, msg.sender_name.clone()));
                                        }
                                    }
                                }
                                list.push(msg);
                                drop(map);
                                self.messages.mark_dirty();
                                self.persist_journal();
                                any = true;
                            }
                        }
                        self.offline_mail_processed.insert(env.message_id);
                    }
                    k if k == crate::offline_mail::OFFLINE_VOICE_CHUNK_KIND => {
                        let (changed, completed, prog) =
                            self.note_offline_chunk(true, &plaintext, &env.message_id);
                        pending_changed |= changed;
                        any |= completed;
                        if let Some((got, tot)) = prog {
                            chunk_progress = Some((got, tot, true));
                        }
                    }
                    k if k == crate::offline_mail::OFFLINE_FILE_CHUNK_KIND => {
                        let (changed, completed, prog) =
                            self.note_offline_chunk(false, &plaintext, &env.message_id);
                        pending_changed |= changed;
                        any |= completed;
                        if let Some((got, tot)) = prog {
                            chunk_progress = Some((got, tot, false));
                        }
                    }
                    "group_sync" => {
                        if let Some(DecryptedChatFrame::GroupSync {
                            group_id,
                            group_name,
                            creator_id,
                            members,
                            version,
                            sig,
                            creator_pubkey_pb,
                            mls,
                        }) = parse_decrypted_chat_frame(&plaintext)
                        {
                            group_syncs.push((
                                from,
                                group_id,
                                group_name,
                                creator_id,
                                members,
                                version,
                                sig,
                                creator_pubkey_pb,
                                mls,
                            ));
                            self.offline_mail_processed.insert(env.message_id);
                        }
                    }
                    _ => {}
                }
            }
        }
        for (
            from,
            group_id,
            group_name,
            creator_id,
            members,
            version,
            sig,
            creator_pubkey_pb,
            mls,
        ) in group_syncs
        {
            self.merge_incoming_group_sync(
                from,
                group_id,
                group_name,
                creator_id,
                members,
                version,
                sig,
                creator_pubkey_pb,
                mls,
            );
            any = true;
        }
        for (pid, name) in inbound {
            self.note_inbound_peer(pid, &name);
        }
        if pending_changed {
            self.persist_offline_pending();
        }
        if self.offline_mail_processed.len() != processed_before {
            self.persist_vault();
        }
        if total > 0 {
            tracing::debug!(
                "VOID: ingest_offline_mailbox total={} skipped_dup={} opened={} new_visible={}",
                total, skipped_dup, opened, any
            );
        }
        if any {
            if self.selected_chat.is_empty() {
                let map = self.messages.lock();
                if let Some(first) = map.keys().next().cloned() {
                    drop(map);
                    self.selected_chat = first;
                }
            }
            self.add_status("Получена офлайн-почта".into());
        } else if let Some((got, tot, voice)) = chunk_progress {
            let label = if voice { "аудио" } else { "файла" };
            self.add_status(format!("📥 Загрузка офлайн-{label}: {got}/{tot} чанков"));
        }
    }

    fn tick_pending_sends(&mut self) {
        let now = Instant::now();
        let mut search_cmds: Vec<PeerId> = Vec::new();
        let mut resend_cmds: Vec<(PeerId, String, String)> = Vec::new();
        let nick = self.local_nickname.clone();

        for p in self.pending_sends.iter_mut() {
            if p.awaiting_session {
                if now.duration_since(p.last_send_at) >= SESSION_WAIT_TIMEOUT {
                    p.awaiting_session = false;
                    p.last_send_at = now
                        .checked_sub(RESEND_GRACE + Duration::from_millis(50))
                        .unwrap_or(now);
                } else {
                    continue;
                }
            }

            if !p.dht_kicked && now.duration_since(p.last_send_at) >= RESEND_GRACE {
                if !search_cmds.contains(&p.peer) {
                    search_cmds.push(p.peer);
                }
                p.dht_kicked = true;
                p.dht_kicked_at = Some(now);
            }

            if let Some(kicked_at) = p.dht_kicked_at {
                let delay = resend_delay_for_attempt(p.attempts);
                if now.duration_since(kicked_at) >= delay {
                    resend_cmds.push((p.peer, p.text.clone(), p.message_id.clone()));
                    p.attempts = p.attempts.saturating_add(1);
                    p.last_send_at = now;
                    p.dht_kicked = false;
                    p.dht_kicked_at = None;
                }
            }
        }

        if !resend_cmds.is_empty() {
            self.publish_outbox_throttled();
        }
        if let Some(tx) = &self.command_tx {
            for peer in search_cmds {
                let _ = tx.try_send(UICommand::EnsureChatSession(peer));
                let _ = tx.try_send(UICommand::SearchPeer(peer));
                if let Some(addrs) = self.contact_addrs.get(&peer) {
                    if !addrs.is_empty() {
                        let _ = tx.try_send(UICommand::DialPeer(peer, addrs.clone()));
                    }
                }
            }
            for (peer, text, message_id) in resend_cmds {
                let _ = tx.try_send(UICommand::EnsureChatSession(peer));
                let _ = tx.try_send(UICommand::SendMessage {
                    sender_name: nick.clone(),
                    text,
                    recipient: Some(peer),
                    message_id: Some(message_id),
                    is_retry: true,
                });
            }
        }

        if let Some(deadline) = self.offline_dht_publish_after {
            if Instant::now() >= deadline {
                self.offline_dht_publish_after = None;
                self.publish_outbox_to_dht();
            }
        }
    }

    fn tick_pending_file_sends(&mut self) {
        const RETRY: Duration = Duration::from_secs(8);
        let now = Instant::now();
        let due: Vec<(
            PeerId,
            String,
            file_transfer::FileKind,
            Option<String>,
            Option<[u8; 16]>,
            String,
            String,
        )> = self
            .pending_file_sends
            .iter()
            .filter(|p| now.duration_since(p.last_attempt) >= RETRY)
            .map(|p| {
                (
                    p.peer,
                    p.path.clone(),
                    p.kind,
                    p.message_id.clone(),
                    p.transfer_id,
                    p.sender_name.clone(),
                    p.filename.clone(),
                )
            })
            .collect();
        for (peer, path, kind, message_id, transfer_id, sender_name, filename) in due {
            if let Some(slot) = self
                .pending_file_sends
                .iter_mut()
                .find(|p| p.peer == peer && p.path == path)
            {
                slot.last_attempt = now;
            }
            self.ensure_peer_routed(peer);
            if let Some(tx) = &self.command_tx {
                let _ = tx.try_send(UICommand::EnsureChatSession(peer));
                let _ = tx.try_send(UICommand::SendFile {
                    recipient: peer,
                    path,
                    kind,
                    message_id,
                    transfer_id,
                    sender_name,
                    filename,
                });
            }
        }
    }

    fn tick_pending_voice_sends(&mut self) {
        const RETRY: Duration = Duration::from_secs(8);
        let now = Instant::now();
        let due: Vec<_> = self
            .pending_voice_sends
            .iter()
            .filter(|p| now.duration_since(p.last_attempt) >= RETRY)
            .map(|p| {
                (
                    p.peer,
                    p.path.clone(),
                    p.duration_secs,
                    p.message_id.clone(),
                    p.transfer_id,
                )
            })
            .collect();
        let nick = self.local_nickname.clone();
        for (peer, path, duration_secs, message_id, transfer_id) in due {
            if let Some(slot) = self
                .pending_voice_sends
                .iter_mut()
                .find(|p| p.message_id == message_id)
            {
                slot.last_attempt = now;
            }
            self.ensure_peer_routed(peer);
            if let Some(tx) = &self.command_tx {
                let _ = tx.try_send(UICommand::EnsureChatSession(peer));
                let _ = tx.try_send(UICommand::SendVoiceMessage {
                    sender_name: nick.clone(),
                    recipient: peer,
                    path,
                    duration_secs,
                    message_id,
                    transfer_id,
                    is_retry: true,
                });
            }
        }
    }

    fn tick_pending_group_voices(&mut self) {
        const RETRY: Duration = Duration::from_secs(8);
        let now = Instant::now();
        let due: Vec<PendingGroupVoice> = self
            .pending_group_voices
            .iter()
            .filter(|p| now.duration_since(p.last_attempt) >= RETRY)
            .cloned()
            .collect();
        let nick = self.local_nickname.clone();
        let local = self.local_peer_id;
        for item in due {
            let too_old = if let Some(slot) = self
                .pending_group_voices
                .iter_mut()
                .find(|p| p.message_id == item.message_id)
            {
                slot.last_attempt = now;
                slot.attempts = slot.attempts.saturating_add(1);
                slot.attempts >= 24
            } else {
                false
            };
            if too_old {
                self.pending_group_voices
                    .retain(|p| p.message_id != item.message_id);
                continue;
            }
            let members: Vec<PeerId> = item
                .members
                .iter()
                .copied()
                .filter(|p| Some(*p) != local)
                .collect();
            if let Some(tx) = &self.command_tx {
                for peer in &members {
                    self.ensure_peer_routed(*peer);
                    let _ = tx.try_send(UICommand::EnsureChatSession(*peer));
                    let _ = tx.try_send(UICommand::SearchPeer(*peer));
                }
                let _ = tx.try_send(UICommand::SendGroupMessage {
                    sender_name: nick.clone(),
                    text: String::new(),
                    group_id: item.group_id,
                    members,
                    message_id: Some(item.message_id),
                    is_retry: true,
                    voice_path: Some(item.path),
                    voice_duration_secs: item.duration_secs,
                    voice_transfer_id: Some(item.transfer_id),
                    voice_only_members: Vec::new(),
                });
            }
        }
    }

    fn tick_pending_group_files(&mut self) {
        const RETRY: Duration = Duration::from_secs(8);
        let now = Instant::now();
        let due: Vec<PendingGroupFile> = self
            .pending_group_files
            .iter()
            .filter(|p| now.duration_since(p.last_attempt) >= RETRY)
            .cloned()
            .collect();
        let nick = self.local_nickname.clone();
        let local = self.local_peer_id;
        for item in due {
            let too_old = if let Some(slot) = self
                .pending_group_files
                .iter_mut()
                .find(|p| p.message_id == item.message_id)
            {
                slot.last_attempt = now;
                slot.attempts = slot.attempts.saturating_add(1);
                slot.attempts >= 24
            } else {
                false
            };
            if too_old {
                self.pending_group_files
                    .retain(|p| p.message_id != item.message_id);
                continue;
            }
            if self.left_groups.contains(&item.group_id) {
                self.pending_group_files
                    .retain(|p| p.message_id != item.message_id);
                continue;
            }
            let members: Vec<PeerId> = item
                .members
                .iter()
                .copied()
                .filter(|p| Some(*p) != local)
                .collect();
            if members.is_empty() {
                continue;
            }
            if let Some(tx) = &self.command_tx {
                for peer in &members {
                    self.ensure_peer_routed(*peer);
                }
                let _ = tx.try_send(UICommand::SendGroupFile {
                    sender_name: nick.clone(),
                    group_id: item.group_id,
                    members,
                    path: item.path,
                    message_id: item.message_id,
                    transfer_id: item.transfer_id,
                    is_retry: true,
                    filename: item.filename,
                });
            }
        }
    }

    fn tick_voice_recorder(&mut self) {
        let became_ready = self.voice_recorder.poll();
        if became_ready {
            self.voice_recording = false;
            self.snapshot_dirty = true;
        } else if let Some(e) = self.voice_recorder.take_error() {
            self.voice_recording = false;
            self.add_status(format!("🎤 {e}"));
            self.snapshot_dirty = true;
        } else {
            self.voice_recording = self.voice_recorder.on_air();
        }
    }

    fn add_status(&mut self, text: String) {
        info!("{text}");
        self.status_log.push(text);
        if self.status_log.len() > 200 {
            let drop_n = self.status_log.len() - 200;
            self.status_log.drain(0..drop_n);
        }
    }

    fn persist_vault(&self) {
        let Some(ref key) = self.vault_master_key else {
            return;
        };
        let mut entries: Vec<AddressBookEntry> = self
            .known_peers
            .iter()
            .map(|(pid, name)| {
                let addrs = self
                    .contact_addrs
                    .get(pid)
                    .map(|v| v.iter().map(|a| a.to_string()).collect())
                    .unwrap_or_default();
                AddressBookEntry {
                    peer_id: pid.to_string(),
                    display_name: name.clone(),
                    addrs,
                    x25519_public: self.peer_prekeys.get(pid).copied(),
                    queue: self.contact_queues.get(pid).cloned(),
                }
            })
            .collect();
        entries.sort_by(|a, b| {
            a.display_name
                .to_lowercase()
                .cmp(&b.display_name.to_lowercase())
        });
        let groups: Vec<GroupChat> = self.groups.values().cloned().collect();
        let left: Vec<String> = self.left_groups.iter().cloned().collect();
        let snap = self.group_mls.snapshot();
                if let Err(e) = Storage::save(
            key,
            &self.local_nickname,
            None,
            None,
            Some(&entries),
            Some(&self.void_bootstrap_strings),
            Some(&groups),
            Some(&left),
            Some(&self.offline_mail_processed.iter().cloned().collect::<Vec<_>>()),
            snap.as_ref(),
        ) {
            warn!("VOID bridge: persist vault: {e}");
        }
    }

    fn persist_journal(&self) {
        let Some(ref key) = self.vault_master_key else {
            return;
        };
        let threads = self.messages.lock().clone();
        let deleted = self.messages.deleted_snapshot();
        if let Err(e) = ChatJournal::save(key, &threads, &deleted) {
            warn!("VOID bridge: persist journal: {e}");
        }
        let _ = self.messages.take_dirty();
    }

    fn persist_outbox(&self) {
        let Some(ref key) = self.vault_master_key else {
            return;
        };
        if let Err(e) = Outbox::save(key, &self.outbox_entries) {
            warn!("VOID bridge: persist outbox: {e}");
        }
    }

    fn persist_offline_pending(&self) {
        let Some(ref key) = self.vault_master_key else {
            return;
        };
        let state = crate::offline_pending::OfflinePendingState {
            pending_offline_env_ids: self.pending_offline_env_ids.clone(),
            pending_offline_voice: self.pending_offline_voice.clone(),
            pending_offline_files: self.pending_offline_files.clone(),
            pending_incoming_voice: self.pending_incoming_voice.clone(),
            pending_incoming_files: self.pending_incoming_files.clone(),
            held_offline_voice: self.held_offline_voice.clone(),
            held_offline_files: self.held_offline_files.clone(),
        };
        if let Err(e) = crate::offline_pending::OfflinePendingStore::save(key, &state) {
            warn!("VOID bridge: persist offline_pending: {e}");
        }
    }

    fn restore_offline_pending(&mut self) {
        let Some(ref key) = self.vault_master_key else {
            return;
        };
        match crate::offline_pending::OfflinePendingStore::load(key) {
            Ok(state) if !state.is_empty() => {
                self.pending_offline_env_ids = state.pending_offline_env_ids;
                self.pending_offline_voice = state.pending_offline_voice;
                self.pending_offline_files = state.pending_offline_files;
                self.pending_incoming_voice = state.pending_incoming_voice;
                self.pending_incoming_files = state.pending_incoming_files;
                self.held_offline_voice = state.held_offline_voice;
                self.held_offline_files = state.held_offline_files;
                info!(
                    "VOID: восстановлен буфер офлайн-вложений (voice_bins={}, file_bins={}, pending_voice={}, pending_files={})",
                    self.pending_offline_voice.len(),
                    self.pending_offline_files.len(),
                    self.pending_incoming_voice.len(),
                    self.pending_incoming_files.len(),
                );
            }
            Ok(_) => {}
            Err(e) => warn!("VOID bridge: load offline_pending: {e}"),
        }
    }

    fn queue_outbox_group_message(
        &mut self,
        group_id: String,
        message_id: String,
        text: String,
        members: &[PeerId],
    ) {
        self.outbox_entries.retain(|e| {
            !matches!(
                e,
                OutboxEntry::GroupMessage { message_id: id, .. } if id == &message_id
            )
        });
        self.outbox_entries.push(OutboxEntry::GroupMessage {
            group_id,
            message_id,
            text,
            members: members.iter().map(|p| p.to_string()).collect(),
        });
        self.persist_outbox();
    }

    fn queue_outbox_group_sync(&mut self, group: &GroupChat, recipient: PeerId) {
        let rec = recipient.to_string();
        self.outbox_entries.retain(|e| {
            !matches!(
                e,
                OutboxEntry::GroupSync { group_id, recipient, .. }
                    if group_id == &group.id && recipient == &rec
            )
        });
        self.outbox_entries.push(OutboxEntry::GroupSync {
            group_id: group.id.clone(),
            group_name: group.name.clone(),
            creator_id: group.creator_id.clone(),
            members: group.members.clone(),
            recipient: rec,
            version: group.version,
        });
        self.persist_outbox();
    }

    fn broadcast_group_sync(&mut self, group: &GroupChat) {
        let Some(local) = self.local_peer_id else {
            return;
        };
        if self.left_groups.contains(&group.id) {
            return;
        }
        let mut group = group.clone();
        self.sign_legacy_creator_version(&mut group);
        let recipients: Vec<PeerId> = group
            .member_peer_ids()
            .into_iter()
            .filter(|p| *p != local)
            .collect();
        if recipients.is_empty() {
            return;
        }
        for pid in &recipients {
            self.queue_outbox_group_sync(&group, *pid);
            self.ensure_peer_routed(*pid);
        }
        self.accelerate_offline_publish();
        if let Some(tx) = &self.command_tx {
                let _ = tx.try_send(UICommand::SendGroupSync {
                    group_id: group.id.clone(),
                    group_name: group.name.clone(),
                    creator_id: group.creator_id.clone(),
                    members: group.members.clone(),
                    recipients,
                    version: group.version,
                    mls: group.mls,
                });
        }
    }

    fn sign_legacy_creator_version(&mut self, group: &mut GroupChat) {
        let Some(local) = self.local_peer_id else {
            return;
        };
        if group.creator_id != local.to_string() || group.version != 0 {
            return;
        }
        group.version = 1;
        let mut persist = false;
        if let Some(stored) = self.groups.get_mut(&group.id) {
            if stored.version == 0 {
                stored.version = 1;
                persist = true;
            }
        }
        if persist {
            self.persist_vault();
        }
    }

    fn sync_groups_to_peer(&mut self, peer: PeerId) {
        let Some(local) = self.local_peer_id else {
            return;
        };
        if peer == local {
            return;
        }
        let peer_str = peer.to_string();
        let groups: Vec<GroupChat> = self
            .groups
            .values()
            .filter(|g| {
                !self.left_groups.contains(&g.id)
                    && g.members.iter().any(|m| m.peer_id == peer_str)
            })
            .cloned()
            .collect();
        for mut group in groups {
            self.sign_legacy_creator_version(&mut group);
            self.queue_outbox_group_sync(&group, peer);
            self.ensure_peer_routed(peer);
            if let Some(tx) = &self.command_tx {
                let _ = tx.try_send(UICommand::SendGroupSync {
                    group_id: group.id.clone(),
                    group_name: group.name.clone(),
                    creator_id: group.creator_id.clone(),
                    members: group.members.clone(),
                    recipients: vec![peer],
                    version: group.version,
                    mls: group.mls,
                });
            }
        }
        if !self
            .outbox_entries
            .iter()
            .any(|e| matches!(e, OutboxEntry::GroupSync { recipient, .. } if recipient == &peer_str))
        {
            return;
        }
        self.accelerate_offline_publish();
    }

    fn merge_incoming_group_sync(
        &mut self,
        from: PeerId,
        group_id: String,
        group_name: String,
        creator_id: String,
        members: Vec<GroupMember>,
        version: u64,
        sig: Vec<u8>,
        creator_pubkey_pb: Vec<u8>,
        mls: bool,
    ) {
        if self.left_groups.contains(&group_id) || !group::validate_group_id(&group_id) {
            return;
        }
        let Some(local) = self.local_peer_id else {
            return;
        };
        let me = local.to_string();
        let signed = crate::protocol::verify_group_sync_signature(
            &group_id,
            &creator_id,
            version,
            &group_name,
            &members,
            &sig,
            &creator_pubkey_pb,
            mls,
        );
        let Some(group::AuthorizedGroupSync {
            name,
            creator_id,
            mut members,
            version,
        }) = group::admit_group_sync(
            self.groups.get(&group_id),
            &from.to_string(),
            &group_name,
            &creator_id,
            members,
            version,
            signed,
        )
        else {
            warn!("VOID: group_sync от {from} отклонён: нет прав или устаревшая версия");
            return;
        };
        if !members.iter().any(|m| m.peer_id == me) {
            return;
        }
        let existing_mls = self.groups.get(&group_id).is_some_and(|g| g.mls);
        let mls = existing_mls || mls;
        if self.groups.get(&group_id).is_some_and(|g| !g.mls) {
            // Уже существующая попарная группа такой и остаётся.
        } else if mls {
            for m in &members {
                if m.peer_id == me {
                    continue;
                }
                let Ok(pid) = m.peer_id.parse::<PeerId>() else {
                    warn!("VOID: MLS-группа отвергла участника без PeerId");
                    return;
                };
                if crate::network::peer_has_mls(pid) {
                    continue;
                }
                warn!("VOID: MLS-группа отвергла {} без HELLO_CAP_MLS", m.peer_id);
                return;
            }
        }
        let mls = if self.groups.get(&group_id).is_some_and(|g| !g.mls) {
            false
        } else {
            mls
        };
        for m in &mut members {
            if m.display_name.trim().is_empty() {
                m.display_name = m
                    .peer_id
                    .parse::<PeerId>()
                    .ok()
                    .and_then(|pid| self.known_peers.get(&pid).cloned())
                    .unwrap_or_else(|| m.peer_id.chars().take(12).collect());
            }
        }
        let created_at = self
            .groups
            .get(&group_id)
            .map(|g| g.created_at.clone())
            .unwrap_or_else(|| {
                chrono::Local::now()
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()
            });
        let is_new = !self.groups.contains_key(&group_id);
        let id = group_id.clone();
        let creator_for_mls = creator_id.clone();
        self.groups.insert(
            id.clone(),
            GroupChat {
                id: id.clone(),
                name: name.clone(),
                creator_id,
                members: members.clone(),
                created_at,
                version,
                mls,
            },
        );
        if mls {
            let peer_id = local.to_string();
            if self.group_mls.snapshot().is_none() {
                self.group_mls = crate::group_mls::GroupMls::open(&peer_id, None);
            }
            if creator_for_mls == peer_id && !self.group_mls.has(&id) {
                let _ = self.group_mls.ensure_group(&id);
            }
            if creator_for_mls != peer_id && !self.group_mls.has(&id) {
                if let (Ok(body), Ok(creator)) = (
                    self.group_mls.key_package(),
                    creator_for_mls.parse::<PeerId>(),
                ) {
                    if let Some(tx) = &self.command_tx {
                        let _ = tx.try_send(UICommand::SendMlsKeyPackage {
                            recipient: creator,
                            group_id: id,
                            body,
                        });
                    }
                }
            }
            self.persist_vault();
        }
        for m in &members {
            if let Ok(pid) = m.peer_id.parse::<PeerId>() {
                if pid != local && !self.known_peers.contains_key(&pid) {
                    self.known_peers.insert(pid, m.display_name.clone());
                }
            }
        }
        self.persist_vault();
        if is_new {
            self.add_status(format!("Вас добавили в группу «{name}»"));
        }
    }

    fn tick_group_sync_outbox(&mut self) {
        const RETRY: Duration = Duration::from_secs(8);
        let now = Instant::now();
        let due = match self.last_group_sync_retry {
            None => !self.outbox_entries.is_empty(),
            Some(t) => now.duration_since(t) >= RETRY,
        };
        if !due {
            return;
        }
        let jobs: Vec<(String, String, String, Vec<GroupMember>, PeerId, u64)> = self
            .outbox_entries
            .iter()
            .filter_map(|e| {
                let OutboxEntry::GroupSync {
                    group_id,
                    group_name,
                    creator_id,
                    members,
                    recipient,
                    version,
                } = e
                else {
                    return None;
                };
                if self.left_groups.contains(group_id) {
                    return None;
                }
                let pid = recipient.parse().ok()?;
                Some((
                    group_id.clone(),
                    group_name.clone(),
                    creator_id.clone(),
                    members.clone(),
                    pid,
                    *version,
                ))
            })
            .collect();
        let local = self.local_peer_id;
        let nick = self.local_nickname.clone();
        let text_jobs: Vec<(String, String, String, Vec<PeerId>)> = self
            .outbox_entries
            .iter()
            .filter_map(|e| {
                let OutboxEntry::GroupMessage {
                    group_id,
                    message_id,
                    text,
                    members,
                } = e
                else {
                    return None;
                };
                if self.left_groups.contains(group_id) {
                    return None;
                }
                let pids: Vec<PeerId> = members
                    .iter()
                    .filter_map(|s| s.parse().ok())
                    .filter(|p| Some(*p) != local)
                    .collect();
                if pids.is_empty() {
                    return None;
                }
                Some((
                    group_id.clone(),
                    message_id.clone(),
                    text.clone(),
                    pids,
                ))
            })
            .collect();
        if jobs.is_empty() && text_jobs.is_empty() {
            return;
        }
        self.last_group_sync_retry = Some(now);
        for (group_id, group_name, creator_id, members, pid, version) in jobs {
            self.ensure_peer_routed(pid);
            if let Some(tx) = &self.command_tx {
                let _ = tx.try_send(UICommand::SendGroupSync {
                    group_id: group_id.clone(),
                    group_name,
                    creator_id,
                    members,
                    recipients: vec![pid],
                    version,
                    mls: self.groups.get(&group_id).is_some_and(|g| g.mls),
                });
            }
        }
        if let Some(tx) = &self.command_tx {
            for (group_id, message_id, text, members) in text_jobs {
                for pid in &members {
                    self.ensure_peer_routed(*pid);
                }
                let mls = self.groups.get(&group_id).is_some_and(|g| g.mls);
                if mls {
                    let msg = ChatMessage {
                        id: message_id.clone(),
                        sender_id: local.map(|p| p.to_string()).unwrap_or_default(),
                        sender_name: nick.clone(),
                        recipient_id: None,
                        text: text.clone(),
                        timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                        delivery: OutgoingDeliveryStatus::Pending,
                        voice: None,
                        file: None,
                        group_id: Some(group_id.clone()),
                    };
                    if let Ok(json) = serde_json::to_vec(&msg) {
                        if let Ok(sealed) = self.group_mls.seal(&group_id, &json) {
                            let _ = tx.try_send(UICommand::SendGroupMls {
                                group_id,
                                epoch: sealed.epoch,
                                body: sealed.body,
                                recipients: members,
                                message_id,
                            });
                            continue;
                        }
                    }
                }
                let _ = tx.try_send(UICommand::SendGroupMessage {
                    sender_name: nick.clone(),
                    text,
                    group_id,
                    members,
                    message_id: Some(message_id),
                    is_retry: true,
                    voice_path: None,
                    voice_duration_secs: 0.0,
                    voice_transfer_id: None,
                    voice_only_members: Vec::new(),
                });
            }
        }
    }

    fn merge_learned_bootstraps(&mut self, learned: Vec<String>) {
        let merged = merge_bootstrap_string_lists(&self.void_bootstrap_strings, &learned);
        if merged != self.void_bootstrap_strings {
            self.void_bootstrap_strings = merged;
            self.persist_vault();
            self.add_status(format!(
                "Vault: {} bootstrap-узл(ов)",
                self.void_bootstrap_strings.len()
            ));
        }
    }

    fn preview_for(&self, chat_id: &str) -> String {
        self.messages
            .lock()
            .get(chat_id)
            .and_then(|v| v.last())
            .map(|m| {
                if m.voice.is_some() {
                    "__void_voice__".into()
                } else if let Some(ref f) = m.file {
                    format!("📄 {}", f.filename)
                } else if m.text.chars().count() > 48 {
                    let t: String = m.text.chars().take(48).collect();
                    format!("{t}…")
                } else {
                    m.text.clone()
                }
            })
            .unwrap_or_default()
    }

    fn snapshot(&mut self) -> SnapshotDto {
        let mut contacts: Vec<ContactDto> = self
            .known_peers
            .iter()
            .map(|(pid, name)| {
                let id = pid.to_string();
                ContactDto {
                    peer_id: id.clone(),
                    display_name: name.clone(),
                    online: self.connected_peer_ids.contains(pid),
                    last_preview: self.preview_for(&id),
                    is_group: false,
                }
            })
            .collect();
        // Чаты из journal без записи в address book (старые входящие до auto-add).
        // preview_for тоже берёт messages.lock — нельзя вызывать, держа этот lock
        // (std::Mutex не реентерабельный → зависание при удалении контакта).
        let orphan_chats: Vec<(String, PeerId, String)> = {
            let map = self.messages.lock();
            map.iter()
                .filter_map(|(key, msgs)| {
                    if group::is_group_thread(key) {
                        return None;
                    }
                    let pid = key.parse::<PeerId>().ok()?;
                    if self.known_peers.contains_key(&pid) {
                        return None;
                    }
                    let label = msgs
                        .last()
                        .map(|m| {
                            if m.sender_id == *key {
                                m.sender_name.clone()
                            } else {
                                key.chars().take(12).collect()
                            }
                        })
                        .unwrap_or_else(|| key.chars().take(12).collect());
                    Some((key.clone(), pid, label))
                })
                .collect()
        };
        for (key, pid, label) in orphan_chats {
            contacts.push(ContactDto {
                peer_id: key.clone(),
                display_name: label,
                online: self.connected_peer_ids.contains(&pid),
                last_preview: self.preview_for(&key),
                is_group: false,
            });
        }
        for g in self.groups.values() {
            let key = group_thread_key(&g.id);
            contacts.push(ContactDto {
                peer_id: key.clone(),
                display_name: g.name.clone(),
                online: false,
                last_preview: self.preview_for(&key),
                is_group: true,
            });
        }
        let known_group_keys: HashSet<String> = self
            .groups
            .keys()
            .map(|id| group_thread_key(id))
            .collect();
        let orphan_groups: Vec<(String, String)> = {
            let map = self.messages.lock();
            map.keys()
                .filter_map(|key| {
                    let gid = group::parse_group_thread_key(key)?;
                    if known_group_keys.contains(key) || self.left_groups.contains(gid) {
                        return None;
                    }
                    Some((
                        key.clone(),
                        format!("Группа {}", &gid[..8.min(gid.len())]),
                    ))
                })
                .collect()
        };
        for (key, label) in orphan_groups {
            contacts.push(ContactDto {
                peer_id: key.clone(),
                display_name: label,
                online: false,
                last_preview: self.preview_for(&key),
                is_group: true,
            });
        }
        contacts.sort_by(|a, b| {
            a.display_name
                .to_lowercase()
                .cmp(&b.display_name.to_lowercase())
        });

        let local_id = self
            .local_peer_id
            .map(|p| p.to_string())
            .unwrap_or_default();
        let messages = if self.selected_chat.is_empty() {
            Vec::new()
        } else {
            let raw = self
                .messages
                .lock()
                .get(&self.selected_chat)
                .cloned()
                .unwrap_or_default();
            raw.into_iter()
                .map(|m| {
                    let outgoing = m.sender_id == local_id;
                    let (file_path, file_missing) = m
                        .file
                        .as_ref()
                        .map(|f| self.resolve_file_state(f, outgoing))
                        .unwrap_or((None, false));
                    MessageDto {
                        outgoing,
                        delivery: match m.delivery {
                            OutgoingDeliveryStatus::Pending => "pending".into(),
                            OutgoingDeliveryStatus::Delivered => "delivered".into(),
                            OutgoingDeliveryStatus::Read => "read".into(),
                        },
                        voice_path: m
                            .voice
                            .as_ref()
                            .and_then(|v| self.lookup_voice_path(&v.transfer_id)),
                        voice_transfer_id: m.voice.as_ref().map(|v| v.transfer_id.clone()),
                        voice_duration_secs: m.voice.as_ref().map(|v| v.duration_secs),
                        file_path,
                        file_missing,
                        file_transfer_id: m.file.as_ref().map(|f| f.transfer_id.clone()),
                        file_name: m.file.as_ref().map(|f| file_transfer::display_filename(&f.filename)),
                        file_size: m.file.as_ref().map(|f| f.size),
                        group_id: m.group_id.clone(),
                        id: m.id,
                        sender_id: m.sender_id,
                        sender_name: m.sender_name,
                        text: m.text,
                        timestamp: m.timestamp,
                    }
                })
                .collect()
        };

        let groups: Vec<GroupDto> = self
            .groups
            .values()
            .map(|g| GroupDto {
                invite_link: build_invite_link(g),
                members: g
                    .members
                    .iter()
                    .map(|m| GroupMemberDto {
                        peer_id: m.peer_id.clone(),
                        display_name: m.display_name.clone(),
                    })
                    .collect(),
                id: g.id.clone(),
                name: g.name.clone(),
                creator_id: g.creator_id.clone(),
            })
            .collect();

        SnapshotDto {
            unlocked: self.unlocked,
            nickname: self.local_nickname.clone(),
            peer_id: local_id,
            public_ip: self.public_ip.clone(),
            connected_peers: self.connected_peers,
            bootstrap_connected: {
                let n = self.bootstrap_connected_count();
                n
            },
            network_ok: !self.connected_peer_ids.is_empty(),
            listen_addrs: self.listen_addrs.clone(),
            relay_reserved: self.relay_hop_ready
                || self
                    .listen_addrs
                    .iter()
                    .any(|a| a.contains("p2p-circuit")),
            relay_hop_pending: self.relay_hop_pending && !self.relay_hop_ready,
            onion_hops: self.onion_hops.clone(),
            onion_traces: if self.onion_trace_enabled {
                self.onion_traces.clone()
            } else {
                Vec::new()
            },
            onion_trace_enabled: self.onion_trace_enabled,
            selected_chat: self.selected_chat.clone(),
            contacts,
            messages,
            bootstraps: self.void_bootstrap_strings.clone(),
            groups,
            status_log: self.status_log.clone(),
            dht_lines: self.dht_lines.clone(),
            dht_total: self.dht_total,
            beacon_active: self.beacon_active,
            incoming_files: self.incoming_file_offers.clone(),
            voice_recording: self.voice_recording,
            voice_recording_secs: self
                .voice_recorder
                .recording_elapsed()
                .unwrap_or(0.0),
            voice_preview_path: self.voice_preview_path.clone(),
            voice_preview_duration: self.voice_preview_duration,
            revision: self.snapshot_rev,
        }
    }

    fn bump_snapshot(&mut self) -> SnapshotDto {
        self.snapshot_rev = self.snapshot_rev.saturating_add(1);
        self.snapshot()
    }
}

/// Shared handle for Tauri commands.
#[derive(Clone)]
pub struct VoidRuntime {
    inner: Arc<Mutex<Inner>>,
    event_tx: mpsc::Sender<NetworkEvent>,
    /// Outbound bridge events for the frontend (optional consumer).
    pub bridge_events: Arc<Mutex<StdReceiver<BridgeEvent>>>,
    bridge_tx: StdSender<BridgeEvent>,
    network_started: Arc<AtomicBool>,
    tokio_handle: tokio::runtime::Handle,
}

impl VoidRuntime {
    pub fn new() -> Self {
        // Tauri-сборка идёт мимо `run()`, поэтому лог в файл включаем здесь,
        // иначе `app.exe` не оставляет логов вообще.
        crate::logging::init();
        let handle = tokio::runtime::Handle::current();
        let (event_tx, event_rx) = mpsc::channel(1024);
        let (bridge_tx, bridge_rx) = std_mpsc::channel();
        let messages = SharedChatMessages::new();
        let inner = Arc::new(Mutex::new(Inner::new(messages.clone())));

        let rt = Self {
            inner: inner.clone(),
            event_tx: event_tx.clone(),
            bridge_events: Arc::new(Mutex::new(bridge_rx)),
            bridge_tx: bridge_tx.clone(),
            network_started: Arc::new(AtomicBool::new(false)),
            tokio_handle: handle.clone(),
        };

        // Event pump: NetworkEvent → state + BridgeEvent
        let pump_inner = inner.clone();
        let pump_bridge = bridge_tx.clone();
        handle.spawn(async move {
            let mut event_rx = event_rx;
            while let Some(ev) = event_rx.recv().await {
                let mut emit_snapshot = false;
                let mut bridge_evs = Vec::new();
                {
                    let mut g = pump_inner.lock().unwrap_or_else(|p| p.into_inner());
                    match ev {
                        NetworkEvent::NewListenAddr(a) => {
                            let s = a.to_string();
                            if !g.listen_addrs.contains(&s) {
                                g.listen_addrs.push(s);
                            }
                            emit_snapshot = true;
                        }
                        NetworkEvent::Connected(pid) => {
                            g.connected_peer_ids.insert(pid);
                            g.recount_connected();
                            for p in g.pending_sends.iter_mut().filter(|p| p.peer == pid) {
                                p.awaiting_session = false;
                                p.dht_kicked = true;
                                p.dht_kicked_at =
                                    Some(Instant::now() - resend_delay_for_attempt(p.attempts));
                            }
                            bridge_evs.push(BridgeEvent::Peer {
                                peer_id: pid.to_string(),
                                online: true,
                            });
                            let want_session = g.known_peers.contains_key(&pid)
                                || g.pending_sends.iter().any(|p| p.peer == pid)
                                || g.groups.values().any(|gr| {
                                    gr.members.iter().any(|m| m.peer_id == pid.to_string())
                                });
                            if want_session {
                                if let Some(tx) = &g.command_tx {
                                    let _ = tx.try_send(UICommand::EnsureChatSession(pid));
                                }
                            }
                            g.sync_groups_to_peer(pid);
                            g.kick_pending_group_for_peer(pid);
                            emit_snapshot = true;
                        }
                        NetworkEvent::Disconnected(pid) | NetworkEvent::MdnsExpired(pid) => {
                            g.connected_peer_ids.remove(&pid);
                            g.recount_connected();
                            if g.bootstrap_connected_count() == 0
                                && !g.listen_addrs.iter().any(|a| a.contains("p2p-circuit"))
                            {
                                g.relay_hop_ready = false;
                                g.relay_hop_pending = false;
                            }
                            bridge_evs.push(BridgeEvent::Peer {
                                peer_id: pid.to_string(),
                                online: false,
                            });
                            emit_snapshot = true;
                        }
                        NetworkEvent::MdnsDiscovered(pid, addr) => {
                            g.contact_addrs.entry(pid).or_default().push(addr);
                        }
                        NetworkEvent::ChatMessage(msg) => {
                            if let Ok(pid) = msg.sender_id.parse::<PeerId>() {
                                if g.connected_peer_ids.insert(pid) {
                                    g.recount_connected();
                                    bridge_evs.push(BridgeEvent::Peer {
                                        peer_id: pid.to_string(),
                                        online: true,
                                    });
                                }
                                if msg.group_id.is_none() && g.local_peer_id != Some(pid) {
                                    g.note_inbound_peer(pid, &msg.sender_name);
                                }
                            }
                            let chat_id = if let Some(gid) = msg.group_id.as_ref() {
                                let local = g
                                    .local_peer_id
                                    .map(|p| p.to_string())
                                    .unwrap_or_default();
                                if !group::validate_group_id(gid)
                                    || g.left_groups.contains(gid)
                                    || !g.groups.get(gid).is_some_and(|gr| {
                                        group::member_may_post(gr, &local, &msg.sender_id)
                                    })
                                {
                                    continue;
                                }
                                group_thread_key(gid)
                            } else if let Some(local) = g.local_peer_id.map(|p| p.to_string()) {
                                if msg.sender_id == local {
                                    msg.recipient_id.clone().unwrap_or(msg.sender_id.clone())
                                } else {
                                    msg.sender_id.clone()
                                }
                            } else {
                                msg.sender_id.clone()
                            };
                            if !g.messages.is_deleted(&msg.id) {
                                if let Some(ref f) = msg.file {
                                    let local = g
                                        .local_peer_id
                                        .map(|p| p.to_string())
                                        .unwrap_or_default();
                                    if msg.sender_id != local {
                                        g.expecting_files
                                            .insert(f.transfer_id.to_ascii_lowercase());
                                    }
                                }
                                let mut map = g.messages.lock();
                                let list = map.entry(chat_id.clone()).or_default();
                                if !list.iter().any(|m| m.id == msg.id) {
                                    list.push(msg);
                                    drop(map);
                                    g.messages.mark_dirty();
                                    g.persist_journal();
                                }
                            }
                            bridge_evs.push(BridgeEvent::Message { chat_id });
                            emit_snapshot = true;
                        }
                        NetworkEvent::Status(text) => {
                            g.add_status(text.clone());
                            bridge_evs.push(BridgeEvent::Status { text });
                        }
                        NetworkEvent::PublicIpConfirmed(ip) => {
                            g.public_ip = Some(ip);
                            emit_snapshot = true;
                        }
                        NetworkEvent::DhtRoutingPeers { total, lines } => {
                            g.dht_total = total;
                            g.dht_lines = lines;
                            emit_snapshot = true;
                        }
                        NetworkEvent::PeerAddress(pid, addr) => {
                            let list = g.contact_addrs.entry(pid).or_default();
                            // Вычищаем ядовитые public NAT; новый addr (в т.ч.
                            // dialer-proven) оставляем.
                            list.retain(|a| a == &addr || multiaddr_lan_or_circuit(a));
                            if !list.contains(&addr) {
                                list.push(addr);
                                g.persist_vault();
                            }
                        }
                        NetworkEvent::BootstrapsLearned(learned) => {
                            g.merge_learned_bootstraps(learned);
                            g.recount_connected();
                            bridge_evs.push(BridgeEvent::Bootstraps {
                                addrs: g.void_bootstrap_strings.clone(),
                            });
                            emit_snapshot = true;
                        }
                        NetworkEvent::BootstrapSession { peer, up } => {
                            if up {
                                g.live_bootstrap_peers.insert(peer);
                                g.add_status(format!(
                                    "🌐 Bootstrap TCP {}",
                                    &peer.to_string()[..12.min(peer.to_string().len())]
                                ));
                            } else {
                                g.live_bootstrap_peers.remove(&peer);
                            }
                            g.recount_connected();
                            emit_snapshot = true;
                        }
                        NetworkEvent::RelayHopReady { relay } => {
                            g.relay_hop_ready = true;
                            g.relay_hop_pending = false;
                            g.add_status(format!(
                                "Relay Hop OK ({})",
                                &relay.to_string()[..12.min(relay.to_string().len())]
                            ));
                            emit_snapshot = true;
                        }
                        NetworkEvent::RelayHopPending { relay } => {
                            if !g.relay_hop_ready {
                                g.relay_hop_pending = true;
                                g.add_status(format!(
                                    "Hop… ({})",
                                    &relay.to_string()[..12.min(relay.to_string().len())]
                                ));
                                emit_snapshot = true;
                            }
                        }
                        NetworkEvent::RelayHopLost { relay } => {
                            g.relay_hop_ready = false;
                            g.relay_hop_pending = false;
                            g.listen_addrs.retain(|a| !a.contains("p2p-circuit"));
                            g.add_status(format!(
                                "Hop сброшен ({})",
                                &relay.to_string()[..12.min(relay.to_string().len())]
                            ));
                            emit_snapshot = true;
                        }
                        NetworkEvent::OnionRoutes { hops, traces } => {
                            g.onion_hops = hops;
                            g.onion_traces = traces
                                .into_iter()
                                .map(|t| OnionTraceDto {
                                    dir: t.dir,
                                    dest: t.dest,
                                    hops: t.hops,
                                })
                                .collect();
                            emit_snapshot = true;
                        }
                        NetworkEvent::MessageDelivered { peer, message_id } => {
                            update_delivery(
                                &g.messages,
                                &peer.to_string(),
                                &message_id,
                                OutgoingDeliveryStatus::Delivered,
                            );
                            g.complete_pending_send(peer, &message_id);
                            g.persist_journal();
                            emit_snapshot = true;
                        }
                        NetworkEvent::MessageAwaitingSession(peer) => {
                            // Не блокируем ретраи надолго, если пир уже online —
                            // иначе ○ висит, пока file/E2EE уже работает.
                            let online = g.connected_peer_ids.contains(&peer);
                            for p in g.pending_sends.iter_mut().filter(|p| p.peer == peer) {
                                p.awaiting_session = !online;
                                p.last_send_at = Instant::now();
                                if !online {
                                    p.dht_kicked = false;
                                    p.dht_kicked_at = None;
                                }
                            }
                        }
                        NetworkEvent::MessageOnWire { peer, message_id } => {
                            if let Some(p) = g
                                .pending_sends
                                .iter_mut()
                                .find(|p| p.peer == peer && p.message_id == message_id)
                            {
                                p.awaiting_session = false;
                                p.last_send_at = Instant::now();
                            }
                        }
                        NetworkEvent::SendFailedDial(peer) => {
                            g.accelerate_offline_publish();
                            for p in g
                                .pending_sends
                                .iter_mut()
                                .filter(|p| p.peer == peer && !p.dht_kicked)
                            {
                                p.awaiting_session = false;
                                p.last_send_at = Instant::now()
                                    .checked_sub(RESEND_GRACE + Duration::from_millis(50))
                                    .unwrap_or_else(Instant::now);
                            }
                            if let Some(addrs) = g.contact_addrs.get(&peer) {
                                if !addrs.is_empty() {
                                    if let Some(tx) = &g.command_tx {
                                        let _ = tx.try_send(UICommand::DialPeer(
                                            peer,
                                            addrs.clone(),
                                        ));
                                    }
                                }
                            }
                            if let Some(tx) = &g.command_tx {
                                let _ = tx.try_send(UICommand::SearchPeer(peer));
                            }
                        }
                        NetworkEvent::OfflineMailbox(envelopes) => {
                            g.ingest_offline_mailbox(envelopes);
                            emit_snapshot = true;
                        }
                        NetworkEvent::MessageRead { peer, message_ids } => {
                            for id in message_ids {
                                update_delivery(
                                    &g.messages,
                                    &peer.to_string(),
                                    &id,
                                    OutgoingDeliveryStatus::Read,
                                );
                            }
                            emit_snapshot = true;
                        }
                        NetworkEvent::PeerPrekey { peer, public_key } => {
                            g.peer_prekeys.insert(peer, public_key);
                            g.persist_vault();
                        }
                        NetworkEvent::ContactQueueUpdated { peer, record } => {
                            g.contact_queues.insert(peer, record);
                            g.persist_vault();
                        }
                        NetworkEvent::FileOffer { filename, .. } => {
                            // Голос и обычные файлы принимаются сетью автоматически.
                            let _ = filename;
                            emit_snapshot = true;
                        }
                        NetworkEvent::FileProgress {
                            transfer_id,
                            sent_chunks,
                            total_chunks,
                            filename,
                            ..
                        } => {
                            if !file_transfer::is_voice_filename(&filename) {
                                g.expecting_files
                                    .insert(hex::encode(transfer_id));
                            }
                            bridge_evs.push(BridgeEvent::FileProgress {
                                transfer_id: hex::encode(transfer_id),
                                sent_chunks,
                                total_chunks,
                                filename,
                            });
                        }
                        NetworkEvent::FileComplete {
                            transfer_id,
                            filename,
                            saved_to,
                            is_outgoing,
                            peer,
                        } => {
                            let tid = hex::encode(transfer_id);
                            g.incoming_file_offers
                                .retain(|f| f.transfer_id != tid);
                            let is_voice = file_transfer::is_voice_filename(&filename);
                            if is_voice {
                                if !saved_to.is_empty() {
                                    g.register_voice_path(&tid, saved_to.clone());
                                } else if let Some(hex_from_name) =
                                    file_transfer::voice_transfer_hex_from_filename(&filename)
                                {
                                    if let Some(p) = g.lookup_voice_path(&hex_from_name) {
                                        g.register_voice_path(&tid, p);
                                    }
                                }
                                if !is_outgoing {
                                    g.add_status("🎤 Голосовое получено".into());
                                }
                            } else {
                                if !saved_to.is_empty() {
                                    g.bind_file_local_path(&tid, &saved_to);
                                } else {
                                    g.expecting_files.remove(&tid);
                                }
                                g.repair_file_public_name(&tid, &filename);
                                g.ensure_file_chat_message(
                                    peer,
                                    &tid,
                                    &filename,
                                    file_transfer::advertised_plain_size(std::path::Path::new(
                                        &saved_to,
                                    )),
                                    is_outgoing,
                                );
                                if !saved_to.is_empty() {
                                    g.bind_file_local_path(&tid, &saved_to);
                                }
                                g.pending_file_sends.retain(|p| p.peer != peer);
                                if is_outgoing {
                                    g.drop_mailed_attach(peer, &transfer_id);
                                    g.note_group_file_delivered(peer, &transfer_id);
                                    g.add_status(format!("✅ Файл «{filename}» доставлен"));
                                }
                                bridge_evs.push(BridgeEvent::FileComplete {
                                    transfer_id: tid,
                                    filename,
                                    saved_to,
                                });
                            }
                            g.kick_pending_for_peer(peer);
                            emit_snapshot = true;
                        }
                        NetworkEvent::FileError { transfer_id, reason, .. } => {
                            g.expecting_files.remove(&hex::encode(transfer_id));
                            g.add_status(format!("Файл: {reason}"));
                            bridge_evs.push(BridgeEvent::Status {
                                text: reason,
                            });
                        }
                        NetworkEvent::FileResendRequest { from, transfer_id } => {
                            if let Some(path) = g.find_resend_path(&transfer_id, from) {
                                let tid_hex = transfer_id_to_hex(&transfer_id);
                                let filename = g.public_name_for_transfer(&tid_hex, &path);
                                let kind = file_transfer::FileKind::from_filename(&filename);
                                g.ensure_peer_routed(from);
                                if let Some(tx) = &g.command_tx {
                                    let _ = tx.try_send(UICommand::EnsureChatSession(from));
                                    let _ = tx.try_send(UICommand::SendFile {
                                        recipient: from,
                                        path,
                                        kind,
                                        message_id: None,
                                        transfer_id: Some(transfer_id),
                                        sender_name: String::new(),
                                        filename,
                                    });
                                }
                            } else if let Some(tx) = &g.command_tx {
                                let _ = tx.try_send(UICommand::RejectFile {
                                    transfer_id,
                                    from,
                                    reason: "файла больше нет".into(),
                                });
                            }
                        }
                        NetworkEvent::VoiceAck {
                            peer,
                            transfer_id,
                            ok,
                        } => {
                            if ok {
                                g.drop_mailed_attach(peer, &transfer_id);
                            }
                            g.pending_voice_sends
                                .retain(|p| p.transfer_id != transfer_id);
                            if ok {
                                g.add_status("Голосовое доставлено".into());
                            } else {
                                g.add_status("Голосовое: ошибка доставки — будет повтор".into());
                            }
                            let _ = peer;
                            emit_snapshot = true;
                        }
                        NetworkEvent::FileSendDeferred {
                            recipient,
                            path,
                            kind,
                        } => {
                            if g.pending_group_files.iter().any(|p| p.path == path) {
                                g.ensure_peer_routed(recipient);
                            } else {
                                if !g
                                    .pending_file_sends
                                    .iter()
                                    .any(|p| p.peer == recipient && p.path == path)
                                {
                                    let filename = g.public_name_for_path(&path);
                                    g.pending_file_sends.push(PendingFileSend {
                                        peer: recipient,
                                        path: path.clone(),
                                        kind,
                                        last_attempt: Instant::now(),
                                        message_id: None,
                                        transfer_id: None,
                                        sender_name: String::new(),
                                        filename,
                                    });
                                }
                                g.ensure_peer_routed(recipient);
                                if let Some(tx) = &g.command_tx {
                                    let _ = tx.try_send(UICommand::EnsureChatSession(recipient));
                                }
                                g.add_status(format!(
                                    "⏳ Файл в очереди — ждём E2EE с {}",
                                    &recipient.to_string()[..8.min(recipient.to_string().len())]
                                ));
                            }
                        }
                        NetworkEvent::VoiceSendDeferred {
                            recipient,
                            path,
                            duration_secs,
                            message_id,
                            transfer_id,
                        } => {
                            if !g
                                .pending_voice_sends
                                .iter()
                                .any(|p| p.message_id == message_id)
                            {
                                g.pending_voice_sends.push(PendingVoiceSend {
                                    peer: recipient,
                                    path,
                                    duration_secs,
                                    message_id,
                                    transfer_id,
                                    last_attempt: Instant::now(),
                                });
                            }
                            g.ensure_peer_routed(recipient);
                            if let Some(tx) = &g.command_tx {
                                let _ = tx.try_send(UICommand::EnsureChatSession(recipient));
                            }
                            g.add_status(format!(
                                "⏳ Голосовое в очереди — ждём E2EE с {}",
                                &recipient.to_string()[..8.min(recipient.to_string().len())]
                            ));
                        }
                        NetworkEvent::PeerIsNotVoidChat(pid)
                        | NetworkEvent::SendFailedUnsupported(pid) => {
                            // Bootstrap-нода без /void/chat — не трогаем контакты.
                            if g.is_bootstrap_peer(&pid) {
                                g.add_status(
                                    "❌ Bootstrap без /void/chat — обновите void-bootstrap-node"
                                        .into(),
                                );
                            } else {
                                g.known_peers.remove(&pid);
                                g.contact_addrs.remove(&pid);
                                g.pending_sends.retain(|p| p.peer != pid);
                                g.pending_file_sends.retain(|p| p.peer != pid);
                                g.pending_voice_sends.retain(|p| p.peer != pid);
                                g.persist_vault();
                                emit_snapshot = true;
                            }
                        }
                        NetworkEvent::GroupSync {
                            from,
                            group_id,
                            group_name,
                            creator_id,
                            members,
                            version,
                            sig,
                            creator_pubkey_pb,
                            mls,
                        } => {
                            let had = g.groups.contains_key(&group_id);
                            g.merge_incoming_group_sync(
                                from,
                                group_id.clone(),
                                group_name,
                                creator_id,
                                members,
                                version,
                                sig,
                                creator_pubkey_pb,
                                mls,
                            );
                            if let Some(added) = g.groups.get(&group_id).filter(|_| !had) {
                                bridge_evs.push(BridgeEvent::Status {
                                    text: format!("Вас добавили в группу «{}»", added.name),
                                });
                            }
                            emit_snapshot = true;
                        }
                        NetworkEvent::GroupLeave { from, group_id, peer_id } => {
                            let allowed = g.groups.get(&group_id).is_some_and(|gchat| {
                                group::may_apply_group_leave(gchat, &from.to_string(), &peer_id)
                            });
                            if !allowed {
                                if g.groups.contains_key(&group_id) {
                                    warn!("VOID: group_leave от {from} за {peer_id} отклонён");
                                }
                            } else {
                                let me = g.local_peer_id.map(|p| p.to_string()).unwrap_or_default();
                                let updated = g.groups.get_mut(&group_id).map(|gchat| {
                                    gchat.members.retain(|m| m.peer_id != peer_id);
                                    if gchat.creator_id == me {
                                        gchat.version = group::next_group_version(gchat.version);
                                    }
                                    gchat.clone()
                                });
                                if let Some(updated) = updated {
                                    if updated.mls && updated.creator_id == me {
                                        if let Ok(commit) = g.group_mls.evict(&updated.id, &peer_id) {
                                            let recipients = updated.member_peer_ids();
                                            if let Some(tx) = &g.command_tx {
                                                let _ = tx.try_send(UICommand::SendGroupMls {
                                                    group_id: updated.id.clone(),
                                                    epoch: commit.epoch,
                                                    body: commit.commit,
                                                    recipients,
                                                    message_id: String::new(),
                                                });
                                            }
                                        }
                                    }
                                    if updated.members.is_empty() {
                                        g.groups.remove(&group_id);
                                    }
                                    g.persist_vault();
                                    if !updated.members.is_empty() {
                                        g.broadcast_group_sync(&updated);
                                    }
                                    emit_snapshot = true;
                                }
                            }
                        }
                        NetworkEvent::GroupDelete { from, group_id } => {
                            if group::may_apply_group_delete(g.groups.get(&group_id), &from.to_string()) {
                                g.group_mls.forget(&group_id);
                                g.groups.remove(&group_id);
                                g.left_groups.insert(group_id);
                                g.persist_vault();
                                emit_snapshot = true;
                            } else {
                                warn!("VOID: group_delete от {from} отклонён: не создатель");
                            }
                        }
                        NetworkEvent::MlsKeyPackage {
                            from,
                            group_id,
                            body,
                        } => {
                            let me = g.local_peer_id.map(|p| p.to_string()).unwrap_or_default();
                            let admit = g.groups.get(&group_id).is_some_and(|gr| {
                                gr.mls
                                    && gr.creator_id == me
                                    && gr.members.iter().any(|m| m.peer_id == from.to_string())
                            });
                            if admit {
                                if let Ok(added) =
                                    g.group_mls.admit(&group_id, &from.to_string(), &body)
                                {
                                    if let Some(tx) = &g.command_tx {
                                        let _ = tx.try_send(UICommand::SendGroupMls {
                                            group_id: group_id.clone(),
                                            epoch: added.epoch,
                                            body: added.welcome,
                                            recipients: vec![from],
                                            message_id: String::new(),
                                        });
                                        let others = g
                                            .groups
                                            .get(&group_id)
                                            .map(|gr| gr.member_peer_ids())
                                            .unwrap_or_default()
                                            .into_iter()
                                            .filter(|p| *p != from && g.local_peer_id != Some(*p))
                                            .collect();
                                        let _ = tx.try_send(UICommand::SendGroupMls {
                                            group_id,
                                            epoch: added.epoch,
                                            body: added.commit,
                                            recipients: others,
                                            message_id: String::new(),
                                        });
                                    }
                                    g.persist_vault();
                                }
                            }
                        }
                        NetworkEvent::GroupMls {
                            from: _,
                            group_id,
                            epoch: _,
                            body,
                        } => {
                            let local = g
                                .local_peer_id
                                .map(|p| p.to_string())
                                .unwrap_or_default();
                            match g.group_mls.take(&group_id, &body) {
                                Ok(crate::group_mls::MlsIn::Application {
                                    sender_peer_id,
                                    plaintext,
                                }) => {
                                    if let Ok(msg) = serde_json::from_slice::<ChatMessage>(&plaintext)
                                    {
                                        if msg.sender_id == sender_peer_id
                                            && msg.group_id.as_deref() == Some(group_id.as_str())
                                            && group::validate_group_id(&group_id)
                                            && !g.left_groups.contains(&group_id)
                                            && g.groups.get(&group_id).is_some_and(|gr| {
                                                group::member_may_post(gr, &local, &sender_peer_id)
                                            })
                                            && !g.messages.is_deleted(&msg.id)
                                        {
                                            let chat_id = group_thread_key(&group_id);
                                            let mut map = g.messages.lock();
                                            let list = map.entry(chat_id.clone()).or_default();
                                            if !list.iter().any(|m| m.id == msg.id) {
                                                list.push(msg);
                                                drop(map);
                                                g.messages.mark_dirty();
                                                g.persist_journal();
                                                bridge_evs.push(BridgeEvent::Message { chat_id });
                                                emit_snapshot = true;
                                            }
                                        }
                                    }
                                }
                                Ok(_) => {
                                    g.persist_vault();
                                    emit_snapshot = true;
                                }
                                Err(_) => {}
                            }
                        }
                        _ => {}
                    }
                    if emit_snapshot {
                        // Debounced below — mark dirty instead of flooding UI.
                        g.snapshot_dirty = true;
                    }
                    for ev in bridge_evs {
                        // Don't push Snapshot here; flusher task coalesces.
                        if !matches!(ev, BridgeEvent::Snapshot(_)) {
                            let _ = pump_bridge.send(ev);
                        }
                    }
                }
            }
        });

        // Coalesce snapshot emits (~8 fps max) — stops chat flicker on connect flaps.
        let flush_inner = inner.clone();
        let flush_bridge = bridge_tx.clone();
        handle.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(120));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let snap = {
                    let mut g = flush_inner.lock().unwrap_or_else(|p| p.into_inner());
                    if !g.snapshot_dirty {
                        continue;
                    }
                    g.snapshot_dirty = false;
                    g.bump_snapshot()
                };
                let _ = flush_bridge.send(BridgeEvent::Snapshot(snap));
            }
        });

        // Delivery loop: DHT search → resend → offline outbox (egui parity).
        let tick_inner = inner.clone();
        handle.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_millis(400));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                interval.tick().await;
                let mut g = tick_inner.lock().unwrap_or_else(|p| p.into_inner());
                if g.unlocked && g.command_tx.is_some() {
                    g.tick_pending_sends();
                    g.tick_pending_file_sends();
                    g.tick_pending_voice_sends();
                    g.tick_pending_group_voices();
                    g.tick_pending_group_files();
                    g.tick_voice_recorder();
                    g.tick_group_sync_outbox();
                }
            }
        });

        rt
    }

    fn emit_snapshot(&self) {
        let snap = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.bump_snapshot()
        };
        let _ = self.bridge_tx.send(BridgeEvent::Snapshot(snap));
    }

    pub fn vault_status(&self) -> Result<VaultStatusDto, String> {
        let kind = detect_vault_unlock_kind()?;
        let unlocked = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .unlocked;
        let beacon = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .beacon_active;
        Ok(VaultStatusDto {
            kind: match kind {
                VaultUnlockKind::CreateProfile => VaultKindDto::CreateProfile,
                VaultUnlockKind::OpenWrappedKey => VaultKindDto::OpenWrappedKey,
                VaultUnlockKind::MigratePlainMaster(_) => VaultKindDto::MigratePlainMaster,
            },
            has_remembered_password: load_remembered_password().is_some(),
            unlocked,
            beacon_active: beacon,
        })
    }

    pub fn set_beacon_active(&self, active: bool) {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .beacon_active = active;
        self.emit_snapshot();
    }

    pub fn get_snapshot(&self) -> SnapshotDto {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        g.snapshot()
    }

    pub fn unlock(
        &self,
        password: String,
        password_confirm: Option<String>,
        remember: bool,
    ) -> Result<SnapshotDto, String> {
        let mut pwd = password;
        let kind = detect_vault_unlock_kind()?;
        let require_confirm = matches!(
            kind,
            VaultUnlockKind::CreateProfile | VaultUnlockKind::MigratePlainMaster(_)
        );
        if pwd.trim().len() < 8 {
            return Err("Укажите пароль не короче 8 символов.".into());
        }
        if require_confirm {
            let c = password_confirm.unwrap_or_default();
            if pwd.trim() != c.trim() {
                return Err("Пароли не совпадают.".into());
            }
        }

        let master_arr: Zeroizing<[u8; 32]> = match &kind {
            VaultUnlockKind::OpenWrappedKey => Storage::unwrap_master_key_file(pwd.trim())
                .map(Zeroizing::new)
                .map_err(|e| {
                    clear_remembered_password();
                    e.to_string()
                })?,
            VaultUnlockKind::MigratePlainMaster(leg) => {
                let plain = **leg;
                Storage::write_wrapped_master_key_file(&plain, pwd.trim())
                    .map_err(|e| e.to_string())?;
                Zeroizing::new(plain)
            }
            VaultUnlockKind::CreateProfile => {
                let mut plain = [0u8; 32];
                rand::thread_rng().fill_bytes(&mut plain);
                Storage::write_wrapped_master_key_file(&plain, pwd.trim())
                    .map_err(|e| e.to_string())?;
                Zeroizing::new(plain)
            }
        };

        if remember {
            let _ = save_remembered_password(pwd.trim());
        } else {
            clear_remembered_password();
        }
        pwd.zeroize();

        let (command_tx, command_rx) = mpsc::channel(1024);
        let command_tx_mdns = command_tx.clone();
        let event_tx = self.event_tx.clone();

        let messages = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .messages
            .clone();

        match kind {
            VaultUnlockKind::OpenWrappedKey | VaultUnlockKind::MigratePlainMaster(_) => {
                let storage = Storage::load(&master_arr).map_err(|e| e.to_string())?;
                let local_key = libp2p::identity::Keypair::from_protobuf_encoding(
                    &storage.keypair_bytes,
                )
                .map_err(|e| e.to_string())?;
                let static_secret = crypto::StaticSecret::from(storage.static_secret_bytes);
                let static_for_inner = crypto::StaticSecret::from(storage.static_secret_bytes);
                let offline_identity = crate::offline_mail::identity_offline_secret(&local_key);
                let my_id = PeerId::from(local_key.public());

                let mut bootstraps = storage.void_bootstraps.clone();
                if bootstraps.is_empty() {
                    let migrated = migrate_void_bootstrap_txt();
                    if !migrated.is_empty() {
                        bootstraps = migrated;
                    }
                }
                bootstraps = merge_bootstrap_string_lists(&bootstraps, &[]);
                let network_bootstraps = void_bootstrap_multiaddrs(&bootstraps);
                let learned: Vec<String> =
                    network_bootstraps.iter().map(|m| m.to_string()).collect();
                bootstraps = merge_bootstrap_string_lists(&bootstraps, &learned);
                if bootstraps != storage.void_bootstraps {
                                            let _ = Storage::save(
                        &master_arr,
                        &storage.nickname,
                        None,
                        None,
                        None,
                        Some(&bootstraps),
                        None,
                        None,
                        None,  // processed_offline_mail_ids
                        None,
                    );
                }

                let mut book = HashMap::new();
                let mut addrs_map: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
                let mut peer_prekeys = HashMap::new();
                let mut contact_queues = HashMap::new();
                for entry in storage.address_book {
                    if let Ok(pid) = entry.peer_id.parse::<PeerId>() {
                        if pid != my_id {
                            book.insert(pid, entry.display_name);
                            if let Some(pk) = entry.x25519_public {
                                peer_prekeys.insert(pid, pk);
                            }
                            if let Some(q) = entry.queue.clone() {
                                if !q.is_empty() {
                                    contact_queues.insert(pid, q);
                                }
                            }
                            let mut parsed: Vec<Multiaddr> = entry
                                .addrs
                                .iter()
                                .filter_map(|s| s.parse().ok())
                                .filter(multiaddr_lan_or_circuit)
                                .collect();
                            if !parsed.is_empty() {
                                addrs_map.entry(pid).or_default().append(&mut parsed);
                            }
                        }
                    }
                }
                let contact_addrs_flat: Vec<(PeerId, Multiaddr)> = addrs_map
                    .iter()
                    .flat_map(|(pid, addrs)| addrs.iter().cloned().map(move |a| (*pid, a)))
                    .collect();
                let left_groups: HashSet<String> = storage.left_groups.into_iter().collect();
                let mut groups_map = HashMap::new();
                for g in storage.groups {
                    if !left_groups.contains(&g.id) {
                        groups_map.insert(g.id.clone(), g);
                    }
                }

                if let Ok((loaded, deleted_ids)) = ChatJournal::load(&master_arr) {
                    *messages.lock() = loaded;
                    messages.load_deleted(deleted_ids);
                }
                let outbox = Outbox::load(&master_arr).unwrap_or_default();
                let identity_key = local_key.clone();
                let loaded_prekeys = crate::offline_mail::load_local_prekeys(
                    &local_key,
                    &crate::paths::data_file(crate::offline_mail::PREKEY_FILE),
                );
                let offline_prekey_secrets = loaded_prekeys
                    .as_ref()
                    .map(|p| p.secrets.clone())
                    .unwrap_or_default();
                let offline_kem_dks = loaded_prekeys
                    .as_ref()
                    .map(|p| p.kem_dks.clone())
                    .unwrap_or_default();
                let offline_opks = loaded_prekeys
                    .as_ref()
                    .map(|p| p.opk_secrets.clone())
                    .unwrap_or_default();
                let spent_opk = loaded_prekeys
                    .map(|p| p.spent_opk)
                    .unwrap_or_default();

                if !self.network_started.swap(true, Ordering::SeqCst) {
                    let file_cache_key = file_transfer::derive_file_cache_key(&master_arr);
                    self.tokio_handle.spawn(run_chat_network(
                        command_rx,
                        event_tx,
                        command_tx_mdns,
                        local_key,
                        static_secret,
                        network_bootstraps,
                        contact_addrs_flat,
                        messages.clone(),
                        file_cache_key,
                    ));
                    let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    g.unlocked = true;
                    g.local_peer_id = Some(my_id);
                    g.local_nickname = storage.nickname;
                    g.vault_master_key = Some(master_arr);
                    g.local_static = Some(static_for_inner);
                    g.offline_identity = offline_identity.clone();
                    g.identity_key = Some(identity_key.clone());
                    g.offline_prekey_secrets = offline_prekey_secrets.clone();
                    g.offline_kem_dks = offline_kem_dks.clone();
                    g.offline_opks = offline_opks.clone();
                    g.spent_opk = spent_opk.clone();
                    g.command_tx = Some(command_tx);
                    g.known_peers = book;
                    g.contact_addrs = addrs_map;
                    g.void_bootstrap_strings = bootstraps;
                    g.groups = groups_map;
                    g.left_groups = left_groups;
                    g.peer_prekeys = peer_prekeys;
                    g.contact_queues = contact_queues.clone();
                    g.group_mls =
                        crate::group_mls::GroupMls::open(&my_id.to_string(), storage.mls_snapshot.as_ref());
                    g.outbox_entries = outbox;
                    g.offline_mail_processed = storage.processed_offline_mail_ids.into_iter().collect();
                    g.restore_offline_pending();
                    g.add_status("Vault разблокирован — сеть запущена".into());
                    if !g.peer_prekeys.is_empty() {
                        let cache: Vec<_> = g.peer_prekeys.iter().map(|(p, k)| (*p, *k)).collect();
                        if let Some(tx) = &g.command_tx {
                            let _ = tx.try_send(UICommand::CachePeerPrekeys(cache));
                        }
                    }
                    if !g.contact_queues.is_empty() {
                        let queues: Vec<_> = g
                            .contact_queues
                            .iter()
                            .map(|(p, q)| (*p, q.clone()))
                            .collect();
                        if let Some(tx) = &g.command_tx {
                            let _ = tx.try_send(UICommand::CacheContactQueues(queues));
                        }
                    }
                    g.watch_all_contacts();
                    if let Some(tx) = &g.command_tx {
                        let _ = tx.try_send(UICommand::FetchOfflineMailbox);
                    }
                    g.schedule_offline_publish();
                    // Restore live-retry queue from durable outbox.
                    let mut routed_on_boot: HashSet<PeerId> = HashSet::new();
                    for entry in g.outbox_entries.clone() {
                        match entry {
                            OutboxEntry::DirectMessage {
                                peer,
                                message_id,
                                text,
                            } => {
                                if let Ok(pid) = peer.parse::<PeerId>() {
                                    g.push_pending_send(pid, text, message_id);
                                    if routed_on_boot.insert(pid) {
                                        g.ensure_peer_routed(pid);
                                    }
                                }
                            }
                            OutboxEntry::GroupSync {
                                group_id,
                                group_name,
                                creator_id,
                                members,
                                recipient,
                                version,
                            } => {
                                if g.left_groups.contains(&group_id) {
                                    continue;
                                }
                                if let Ok(pid) = recipient.parse::<PeerId>() {
                                    if routed_on_boot.insert(pid) {
                                        g.ensure_peer_routed(pid);
                                    }
                                    if let Some(tx) = &g.command_tx {
                                        let _ = tx.try_send(UICommand::SendGroupSync {
                                            group_id: group_id.clone(),
                                            group_name,
                                            creator_id,
                                            members,
                                            recipients: vec![pid],
                                            version,
                                            mls: g.groups.get(&group_id).is_some_and(|gr| gr.mls),
                                        });
                                    }
                                }
                            }
                            OutboxEntry::GroupMessage { members, .. } => {
                                for m in members {
                                    if let Ok(pid) = m.parse::<PeerId>() {
                                        if g.local_peer_id != Some(pid) && routed_on_boot.insert(pid)
                                        {
                                            g.ensure_peer_routed(pid);
                                        }
                                    }
                                }
                            }
                            OutboxEntry::DirectVoice { peer, .. }
                            | OutboxEntry::DirectFile { peer, .. } => {
                                if let Ok(pid) = peer.parse::<PeerId>() {
                                    if routed_on_boot.insert(pid) {
                                        g.ensure_peer_routed(pid);
                                    }
                                }
                            }
                            OutboxEntry::GroupVoice { members, .. }
                            | OutboxEntry::GroupFile { members, .. } => {
                                for m in members {
                                    if let Ok(pid) = m.parse::<PeerId>() {
                                        if g.local_peer_id != Some(pid) && routed_on_boot.insert(pid)
                                        {
                                            g.ensure_peer_routed(pid);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    // Bare IP без /p2p/: JoinViaNode только если нет ни одного полного
                    // bootstrap — иначе второй TCP к той же ноде убивает первый.
                    let complete = void_bootstrap_multiaddrs(&g.void_bootstrap_strings);
                    if complete.is_empty() {
                        let bare: Vec<String> = g
                            .void_bootstrap_strings
                            .iter()
                            .filter(|s| void_bootstrap_multiaddrs(&[(*s).clone()]).is_empty())
                            .cloned()
                            .collect();
                        if let Some(tx) = &g.command_tx {
                            for s in bare {
                                let _ = tx.try_send(UICommand::JoinViaNode(s));
                            }
                        }
                    }
                } else {
                    // Network already running — keep existing command_tx (do not orphan the swarm).
                    drop(command_rx);
                    let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    g.unlocked = true;
                    g.local_peer_id = Some(my_id);
                    g.local_nickname = storage.nickname;
                    g.vault_master_key = Some(master_arr);
                    g.local_static = Some(static_for_inner);
                    g.offline_identity = offline_identity.clone();
                    g.identity_key = Some(identity_key);
                    g.offline_prekey_secrets = offline_prekey_secrets;
                    g.offline_kem_dks = offline_kem_dks;
                    g.offline_opks = offline_opks;
                    g.spent_opk = spent_opk;
                    g.known_peers = book;
                    g.contact_addrs = addrs_map;
                    g.void_bootstrap_strings = bootstraps;
                    g.groups = groups_map;
                    g.left_groups = left_groups;
                    g.peer_prekeys = peer_prekeys;
                    g.contact_queues = contact_queues;
                    g.group_mls =
                        crate::group_mls::GroupMls::open(&my_id.to_string(), storage.mls_snapshot.as_ref());
                    g.outbox_entries = outbox;
                    g.offline_mail_processed = storage.processed_offline_mail_ids.into_iter().collect();
                    g.restore_offline_pending();
                }
            }
            VaultUnlockKind::CreateProfile => {
                let local_key = libp2p::identity::Keypair::generate_ed25519();
                let static_secret =
                    crypto::StaticSecret::random_from_rng(&mut rand::rngs::OsRng);
                let static_for_inner = crypto::StaticSecret::from(*static_secret.as_bytes());
                let offline_identity = crate::offline_mail::identity_offline_secret(&local_key);
                let my_id = PeerId::from(local_key.public());
                let nickname = format!("User_{}", &my_id.to_string()[..4]);
                                Storage::save(
                    &master_arr,
                    &nickname,
                    Some(&local_key),
                    Some(&static_secret),
                    None,
                    None,
                    None,
                    None,
                    None,  // processed_offline_mail_ids
                    None,
                )
                .map_err(|e| {
                    let _ = std::fs::remove_file(crate::paths::data_file(Storage::KEY_FILE));
                    e.to_string()
                })?;
                let identity_key = local_key.clone();
                let loaded_prekeys = crate::offline_mail::load_local_prekeys(
                    &local_key,
                    &crate::paths::data_file(crate::offline_mail::PREKEY_FILE),
                );
                let offline_prekey_secrets = loaded_prekeys
                    .as_ref()
                    .map(|p| p.secrets.clone())
                    .unwrap_or_default();
                let offline_kem_dks = loaded_prekeys
                    .as_ref()
                    .map(|p| p.kem_dks.clone())
                    .unwrap_or_default();
                let offline_opks = loaded_prekeys
                    .as_ref()
                    .map(|p| p.opk_secrets.clone())
                    .unwrap_or_default();
                let spent_opk = loaded_prekeys
                    .map(|p| p.spent_opk)
                    .unwrap_or_default();

                if !self.network_started.swap(true, Ordering::SeqCst) {
                    let file_cache_key = file_transfer::derive_file_cache_key(&master_arr);
                    self.tokio_handle.spawn(run_chat_network(
                        command_rx,
                        event_tx,
                        command_tx_mdns,
                        local_key,
                        static_secret,
                        Vec::new(),
                        Vec::new(),
                        messages.clone(),
                        file_cache_key,
                    ));
                    let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    g.unlocked = true;
                    g.local_peer_id = Some(my_id);
                    g.local_nickname = nickname;
                    g.vault_master_key = Some(master_arr);
                    g.local_static = Some(static_for_inner);
                    g.offline_identity = offline_identity.clone();
                    g.identity_key = Some(identity_key.clone());
                    g.offline_prekey_secrets = offline_prekey_secrets.clone();
                    g.offline_kem_dks = offline_kem_dks.clone();
                    g.offline_opks = offline_opks.clone();
                    g.spent_opk = spent_opk.clone();
                    g.command_tx = Some(command_tx);
                    g.add_status("Профиль создан — войдите в сеть через IP ноды".into());
                } else {
                    drop(command_rx);
                    let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                    g.unlocked = true;
                    g.local_peer_id = Some(my_id);
                    g.local_nickname = nickname;
                    g.vault_master_key = Some(master_arr);
                    g.local_static = Some(static_for_inner);
                    g.offline_identity = offline_identity.clone();
                    g.identity_key = Some(identity_key);
                    g.offline_prekey_secrets = offline_prekey_secrets;
                    g.offline_kem_dks = offline_kem_dks;
                    g.offline_opks = offline_opks;
                    g.spent_opk = spent_opk;
                }
            }
        }

        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn try_auto_unlock(&self) -> Result<Option<SnapshotDto>, String> {
        let kind = detect_vault_unlock_kind()?;
        if !matches!(kind, VaultUnlockKind::OpenWrappedKey) {
            return Ok(None);
        }
        let Some(pwd) = load_remembered_password() else {
            return Ok(None);
        };
        Ok(Some(self.unlock(pwd, None, true)?))
    }

    pub fn select_chat(&self, chat_id: String) -> SnapshotDto {
        let snap = {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.selected_chat = chat_id.clone();
            if group::parse_group_thread_key(&chat_id).is_none() {
                if let Ok(pid) = chat_id.parse::<PeerId>() {
                    if !g.known_peers.contains_key(&pid) {
                        let label = g
                            .messages
                            .lock()
                            .get(&chat_id)
                            .and_then(|msgs| msgs.last())
                            .map(|m| {
                                if m.sender_id == chat_id {
                                    m.sender_name.clone()
                                } else {
                                    chat_id.chars().take(12).collect()
                                }
                            })
                            .unwrap_or_else(|| chat_id.chars().take(12).collect());
                        g.note_inbound_peer(pid, &label);
                    } else {
                        g.ensure_peer_routed(pid);
                    }
                }
            }
            g.bump_snapshot()
        };
        let _ = self.bridge_tx.send(BridgeEvent::Snapshot(snap.clone()));
        snap
    }

    pub fn send_message(&self, text: String) -> Result<SnapshotDto, String> {
        let text = text.trim().to_string();
        if text.is_empty() {
            return Err("Пустое сообщение".into());
        }
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !g.unlocked {
            return Err("Vault заблокирован".into());
        }
        let chat = g.selected_chat.clone();
        if chat.is_empty() {
            return Err("Выберите чат".into());
        }
        let local = g.local_peer_id.ok_or("Нет PeerId")?;
        let nick = g.local_nickname.clone();
        let mid = new_message_id();
        let ts = chrono::Local::now().format("%H:%M:%S").to_string();

        if let Some(gid) = group::parse_group_thread_key(&chat) {
            let gid = gid.to_string();
            let Some(group) = g.groups.get(&gid).cloned() else {
                return Err("Группа не найдена".into());
            };
            let members = group.member_peer_ids();
            let targets: Vec<PeerId> = members
                .iter()
                .copied()
                .filter(|p| *p != local)
                .collect();
            if targets.is_empty() {
                return Err("В группе нет других участников".into());
            }
            let msg = ChatMessage {
                id: mid.clone(),
                sender_id: local.to_string(),
                sender_name: nick.clone(),
                recipient_id: None,
                text: text.clone(),
                timestamp: ts,
                delivery: OutgoingDeliveryStatus::Pending,
                voice: None,
                file: None,
                group_id: Some(gid.clone()),
            };
            g.messages.lock().entry(chat).or_default().push(msg.clone());
            g.messages.mark_dirty();
            g.persist_journal();
            for pid in &targets {
                g.ensure_peer_routed(*pid);
            }
            g.queue_outbox_group_message(gid.clone(), mid.clone(), text.clone(), &members);
            g.schedule_offline_publish();
            g.publish_outbox_to_dht();
            if group.mls {
                let json = serde_json::to_vec(&msg).map_err(|e| e.to_string())?;
                let sealed = g.group_mls.seal(&gid, &json).map_err(|e| e.to_string())?;
                g.persist_vault();
                if let Some(tx) = &g.command_tx {
                    let _ = tx.try_send(UICommand::SendGroupMls {
                        group_id: gid,
                        epoch: sealed.epoch,
                        body: sealed.body,
                        recipients: targets,
                        message_id: mid,
                    });
                }
            } else if let Some(tx) = &g.command_tx {
                let _ = tx.try_send(UICommand::SendGroupMessage {
                    sender_name: nick,
                    text,
                    group_id: gid,
                    members: targets,
                    message_id: Some(mid),
                    is_retry: false,
                    voice_path: None,
                    voice_duration_secs: 0.0,
                    voice_transfer_id: None,
                    voice_only_members: Vec::new(),
                });
            }
        } else {
            let peer: PeerId = chat.parse().map_err(|_| "Неверный PeerId чата")?;
            let msg = ChatMessage {
                id: mid.clone(),
                sender_id: local.to_string(),
                sender_name: nick.clone(),
                recipient_id: Some(chat.clone()),
                text: text.clone(),
                timestamp: ts,
                delivery: OutgoingDeliveryStatus::Pending,
                voice: None,
                file: None,
            group_id: None,
            };
            g.messages.lock().entry(chat).or_default().push(msg);
            g.messages.mark_dirty();
            g.persist_journal();
            g.outbox_entries.push(OutboxEntry::DirectMessage {
                peer: peer.to_string(),
                message_id: mid.clone(),
                text: text.clone(),
            });
            g.persist_outbox();
            g.push_pending_send(peer, text.clone(), mid.clone());
            g.ensure_peer_routed(peer);
            // Всегда резервная офлайн-почта: «connected» может быть только к
            // bootstrap без живого circuit к контакту (NAT) — live Encrypted
            // тогда не доходит, а Store всё равно спасёт доставку.
            g.schedule_offline_publish();
            g.publish_outbox_to_dht();
            if !g.connected_peer_ids.contains(&peer) {
                g.add_status(format!(
                    "Офлайн-почта → {}… (пир не в сети; сверьте PeerId с Mac)",
                    &peer.to_string()[..12.min(peer.to_string().len())]
                ));
            }
            if let Some(tx) = &g.command_tx {
                if let Err(e) = tx.try_send(UICommand::SendMessage {
                    sender_name: nick,
                    text,
                    recipient: Some(peer),
                    message_id: Some(mid),
                    is_retry: false,
                }) {
                    eprintln!("VOID: SendMessage drop: {e}");
                }
            }
        }
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn add_contact(&self, peer_or_addr: String, name: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let input = peer_or_addr.trim().to_string();
        if input.is_empty() {
            return Err("Укажите PeerId собеседника (Меню → Настройки → Ваш Peer ID)".into());
        }
        let pid = parse_peer_id_loose(&input).ok_or_else(|| {
            "Нужен PeerId. Один IP без /p2p/<PeerId> контакт не создаёт — скопируйте Peer ID из Настроек у собеседника.".to_string()
        })?;
        if g.local_peer_id == Some(pid) {
            return Err("Это ваш собственный PeerId".into());
        }
        let display = if name.trim().is_empty() {
            pid.to_string().chars().take(12).collect()
        } else {
            name.trim().to_string()
        };
        g.known_peers.insert(pid, display.clone());
        if let Some((addrs, _)) = parse_seed_dial_addrs(&input) {
            let slot = g.contact_addrs.entry(pid).or_default();
            for ma in &addrs {
                if peer_id_from_multiaddr(ma).is_some() && !slot.iter().any(|a| a == ma) {
                    slot.push(ma.clone());
                }
            }
            let with_pid: Vec<Multiaddr> = slot
                .iter()
                .filter(|a| peer_id_from_multiaddr(a).is_some())
                .cloned()
                .collect();
            if let Some(tx) = &g.command_tx {
                if !with_pid.is_empty() {
                    let _ = tx.try_send(UICommand::DialPeer(pid, with_pid));
                }
            }
        }
        g.selected_chat = pid.to_string();
        g.persist_vault();
        g.watch_all_contacts();
        g.ensure_peer_routed(pid);
        g.add_status(format!("Контакт добавлен: {display}"));
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn remove_contact(&self, peer_id: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let pid: PeerId = peer_id.parse().map_err(|_| "Неверный PeerId")?;
        g.known_peers.remove(&pid);
        g.contact_addrs.remove(&pid);
        g.peer_prekeys.remove(&pid);
        g.connected_peer_ids.remove(&pid);
        g.recount_connected();
        if g.selected_chat == peer_id {
            g.selected_chat.clear();
        }
        let msgs = g
            .messages
            .lock()
            .remove(&peer_id)
            .unwrap_or_default();
        let ids: Vec<String> = msgs.iter().map(|m| m.id.clone()).collect();
        g.unlink_cached_files(&msgs);
        g.messages.mark_deleted(ids);
        g.messages.mark_dirty();
        g.persist_journal();
        g.pending_sends.retain(|p| p.peer != pid);
        g.pending_file_sends.retain(|p| p.peer != pid);
        g.pending_voice_sends.retain(|p| p.peer != pid);
        g.outbox_entries.retain(|e| match e {
            OutboxEntry::DirectMessage { peer, .. }
            | OutboxEntry::DirectVoice { peer, .. }
            | OutboxEntry::DirectFile { peer, .. } => peer != &peer_id,
            _ => true,
        });
        g.persist_outbox();
        g.persist_vault();
        if let Some(tx) = &g.command_tx {
            let _ = tx.try_send(UICommand::ForgetContact(pid));
        }
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn rename_contact(&self, peer_id: String, name: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let pid: PeerId = peer_id.parse().map_err(|_| "Неверный PeerId")?;
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            return Err("Имя пустое".into());
        }
        g.known_peers.insert(pid, trimmed);
        g.persist_vault();
        g.ensure_peer_routed(pid);
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn clear_chat(&self, peer_id: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let chat_key = if group::parse_group_thread_key(&peer_id).is_some() {
            peer_id.clone()
        } else {
            let pid: PeerId = peer_id.parse().map_err(|_| "Неверный PeerId")?;
            g.pending_sends.retain(|p| p.peer != pid);
            g.pending_file_sends.retain(|p| p.peer != pid);
            g.pending_voice_sends.retain(|p| p.peer != pid);
            pid.to_string()
        };
        let msgs = g
            .messages
            .lock()
            .remove(&chat_key)
            .unwrap_or_default();
        let ids: Vec<String> = msgs.iter().map(|m| m.id.clone()).collect();
        g.unlink_cached_files(&msgs);
        g.messages.mark_deleted(ids);
        g.messages.mark_dirty();
        g.persist_journal();
        g.add_status("Переписка очищена".into());
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    fn send_cmd(&self, cmd: UICommand) -> Result<(), String> {
        let tx = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .command_tx
            .clone()
            .ok_or_else(|| "Сеть ещё не запущена".to_string())?;
        // Prefer async send so we don't silently drop under load (try_send).
        match self.tokio_handle.block_on(async {
            tokio::time::timeout(Duration::from_secs(3), tx.send(cmd)).await
        }) {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err("Сетевой канал закрыт".into()),
            Err(_) => Err("Таймаут команды сети".into()),
        }
    }

    pub fn join_via_node(&self, input: String) -> Result<SnapshotDto, String> {
        let input = input.trim().to_string();
        if input.is_empty() {
            return Err("Укажите IP или multiaddr".into());
        }
        self.send_cmd(UICommand::JoinViaNode(input.clone()))?;
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.add_status(format!("Вход в сеть через {input}…"));
        }
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn reload_bootstraps(&self) -> Result<SnapshotDto, String> {
        let list = self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .void_bootstrap_strings
            .clone();
        self.send_cmd(UICommand::ReloadBootstraps(list))?;
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn set_onion_trace(&self, enabled: bool) -> Result<SnapshotDto, String> {
        self.send_cmd(UICommand::SetOnionTrace(enabled))?;
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.onion_trace_enabled = enabled;
            if !enabled {
                g.onion_traces.clear();
            }
        }
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn snapshot_dht(&self) -> Result<SnapshotDto, String> {
        self.send_cmd(UICommand::SnapshotDhtRoutingPeers)?;
        Ok(self.get_snapshot())
    }

    pub fn set_nickname(&self, nickname: String) -> Result<SnapshotDto, String> {
        let nick = nickname.trim().to_string();
        if nick.is_empty() {
            return Err("Пустой ник".into());
        }
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.local_nickname = nick;
            g.persist_vault();
        }
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn send_file(&self, path: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let chat = g.selected_chat.clone();
        if chat.is_empty() {
            return Err("Выберите чат".into());
        }
        let local = g.local_peer_id.ok_or("нет peer")?;
        let nick = g.local_nickname.clone();
        let filename = file_transfer::safe_filename(&path);
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if !std::path::Path::new(&path).is_file() {
            return Err("Файл недоступен".into());
        }
        if size > file_transfer::MAX_FILE_SIZE {
            return Err(format!(
                "Файл слишком большой (> {} МБ)",
                file_transfer::MAX_FILE_SIZE / 1024 / 1024
            ));
        }
        let mid = new_message_id();
        let mut tid = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut tid);
        let tid_hex = transfer_id_to_hex(&tid);
        let key = g.file_cache_key()?;
        let path = file_transfer::copy_into_file_cache(
            std::path::Path::new(&path),
            &tid_hex,
            &filename,
            &key,
        )?
        .display()
        .to_string();
        g.register_file_path(&tid_hex, path.clone());
        let kind = file_transfer::FileKind::from_filename(&filename);
        let file_meta = FileMeta {
            transfer_id: tid_hex.clone(),
            filename: filename.clone(),
            size,
            local_path: Some(path.clone()),
            sha256: String::new(),
        };
        if let Some(gid) = group::parse_group_thread_key(&chat) {
            let gid = gid.to_string();
            let Some(group) = g.groups.get(&gid).cloned() else {
                return Err("Группа не найдена".into());
            };
            let members = group.member_peer_ids();
            let targets: Vec<PeerId> = members
                .iter()
                .copied()
                .filter(|p| *p != local)
                .collect();
            if targets.is_empty() {
                return Err("В группе нет других участников".into());
            }
            let msg = ChatMessage {
                id: mid.clone(),
                sender_id: local.to_string(),
                sender_name: nick.clone(),
                recipient_id: None,
                text: String::new(),
                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                delivery: OutgoingDeliveryStatus::Pending,
                voice: None,
                file: Some(file_meta),
                group_id: Some(gid.clone()),
            };
            g.messages.lock().entry(chat).or_default().push(msg);
            g.messages.mark_dirty();
            g.persist_journal();
            for pid in &targets {
                g.ensure_peer_routed(*pid);
            }
            if crate::offline_attach::load_offline_file(&path, &filename, Some(&key)).is_some() {
                g.outbox_entries.push(OutboxEntry::GroupFile {
                    group_id: gid.clone(),
                    message_id: mid.clone(),
                    transfer_id: tid_hex.clone(),
                    filename: filename.clone(),
                    path: path.clone(),
                    members: targets.iter().map(|p| p.to_string()).collect(),
                });
                g.persist_outbox();
                g.publish_outbox_to_dht();
            } else {
                g.add_status(format!(
                    "ℹ️ Файл «{filename}» > 8 МБ — передастся при подключении участников онлайн"
                ));
            }
            if let Some(tx) = &g.command_tx {
                let _ = tx.try_send(UICommand::SendGroupFile {
                    sender_name: nick.clone(),
                    group_id: gid.clone(),
                    members: targets.clone(),
                    path: path.clone(),
                    message_id: mid.clone(),
                    transfer_id: tid,
                    is_retry: false,
                    filename: filename.clone(),
                });
            }
            if !g
                .pending_group_files
                .iter()
                .any(|p| p.message_id == mid)
            {
                g.pending_group_files.push(PendingGroupFile {
                    group_id: gid,
                    members: targets,
                    path,
                    message_id: mid,
                    transfer_id: tid,
                    filename,
                    last_attempt: Instant::now(),
                    attempts: 0,
                });
            }
        } else {
            let peer: PeerId = chat.parse().map_err(|_| "Выберите чат")?;
            let msg = ChatMessage {
                id: mid.clone(),
                sender_id: local.to_string(),
                sender_name: nick.clone(),
                recipient_id: Some(chat.clone()),
                text: String::new(),
                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                delivery: OutgoingDeliveryStatus::Pending,
                voice: None,
                file: Some(file_meta),
                group_id: None,
            };
            g.messages.lock().entry(chat).or_default().push(msg);
            g.messages.mark_dirty();
            g.persist_journal();
            g.ensure_peer_routed(peer);
            if crate::offline_attach::load_offline_file(&path, &filename, Some(&key)).is_some() {
                g.outbox_entries.push(OutboxEntry::DirectFile {
                    peer: peer.to_string(),
                    message_id: mid.clone(),
                    transfer_id: tid_hex.clone(),
                    filename: filename.clone(),
                    path: path.clone(),
                });
                g.persist_outbox();
                g.publish_outbox_to_dht();
            } else {
                g.add_status(format!(
                    "ℹ️ Файл «{filename}» > 8 МБ — передастся при подключении собеседника онлайн"
                ));
            }
            if let Some(tx) = &g.command_tx {
                let _ = tx.try_send(UICommand::EnsureChatSession(peer));
                let _ = tx.try_send(UICommand::SendFile {
                    recipient: peer,
                    path: path.clone(),
                    kind,
                    message_id: Some(mid.clone()),
                    transfer_id: Some(tid),
                    sender_name: nick.clone(),
                    filename: filename.clone(),
                });
            }
            if !g
                .pending_file_sends
                .iter()
                .any(|p| p.peer == peer && p.path == path)
            {
                g.pending_file_sends.push(PendingFileSend {
                    peer,
                    path,
                    kind,
                    last_attempt: Instant::now(),
                    message_id: Some(mid),
                    transfer_id: Some(tid),
                    sender_name: nick,
                    filename,
                });
            }
        }
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn save_file_to_downloads(&self, transfer_id_hex: String) -> Result<String, String> {
        let tid_hex = transfer_id_hex.to_ascii_lowercase();
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let chat = g.selected_chat.clone();
        if chat.is_empty() {
            return Err("Выберите чат".into());
        }
        let (filename, journal_path) = {
            let map = g.messages.lock();
            map.get(&chat)
                .and_then(|msgs| {
                    msgs.iter().find_map(|m| {
                        m.file.as_ref().and_then(|f| {
                            f.transfer_id.eq_ignore_ascii_case(&tid_hex).then(|| {
                                (f.filename.clone(), f.local_path.clone())
                            })
                        })
                    })
                })
                .ok_or_else(|| "файл не найден в чате".to_string())?
        };
        let src = journal_path
            .filter(|p| std::path::Path::new(p).is_file())
            .or_else(|| g.lookup_file_path(&tid_hex))
            .or_else(|| {
                let p = file_transfer::cache_path_for(&tid_hex, &filename);
                p.is_file().then(|| p.display().to_string())
            })
            .or_else(|| {
                let p = file_transfer::legacy_cache_path(&tid_hex, &filename);
                p.is_file().then(|| p.display().to_string())
            })
            .ok_or_else(|| "файла нет в локальном хранилище".to_string())?;
        let key = g.file_cache_key()?;
        drop(g);
        let dest = file_transfer::export_cached_to_downloads(
            std::path::Path::new(&src),
            &filename,
            &key,
        )?;
        if let Some(name) = dest.file_name().and_then(|n| n.to_str()) {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.repair_file_public_name(&tid_hex, name);
        }
        Ok(dest.display().to_string())
    }

    pub fn delete_message(&self, message_id: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let chat = g.selected_chat.clone();
        if chat.is_empty() {
            return Err("Выберите чат".into());
        }
        let removed = {
            let mut map = g.messages.lock();
            map.get_mut(&chat).and_then(|list| {
                list.iter()
                    .position(|m| m.id == message_id)
                    .map(|idx| list.remove(idx))
            })
        };
        let Some(msg) = removed else {
            return Err("сообщение не найдено".into());
        };
        g.unlink_cached_files(std::slice::from_ref(&msg));
        g.messages.mark_deleted(vec![msg.id.clone()]);
        g.messages.mark_dirty();
        g.persist_journal();
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn accept_file(&self, transfer_id_hex: String, save_dir: Option<String>) -> Result<(), String> {
        let tid = parse_transfer_id(&transfer_id_hex)?;
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let from = g
            .incoming_file_offers
            .iter()
            .find(|f| f.transfer_id == transfer_id_hex)
            .map(|f| f.from.clone())
            .ok_or("Предложение не найдено")?;
        let peer: PeerId = from.parse().map_err(|_| "bad peer")?;
        if let Some(tx) = &g.command_tx {
            let _ = tx.try_send(UICommand::EnsureChatSession(peer));
            let _ = tx.try_send(UICommand::AcceptFile {
                transfer_id: tid,
                from: peer,
                save_dir,
            });
        }
        Ok(())
    }

    pub fn reject_file(&self, transfer_id_hex: String) -> Result<(), String> {
        let tid = parse_transfer_id(&transfer_id_hex)?;
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let from = g
            .incoming_file_offers
            .iter()
            .find(|f| f.transfer_id == transfer_id_hex)
            .map(|f| f.from.clone())
            .ok_or("Предложение не найдено")?;
        let peer: PeerId = from.parse().map_err(|_| "bad peer")?;
        g.incoming_file_offers
            .retain(|f| f.transfer_id != transfer_id_hex);
        if let Some(tx) = &g.command_tx {
            let _ = tx.try_send(UICommand::RejectFile {
                transfer_id: tid,
                from: peer,
                reason: "rejected".into(),
            });
        }
        Ok(())
    }

    pub fn start_voice(&self) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if g.selected_chat.is_empty() {
            return Err("Выберите чат".into());
        }
        g.voice_preview_path = None;
        g.voice_preview_duration = None;
        g.voice_recorder.discard_ready();
        if g.voice_recorder.on_air() {
            g.voice_recording = true;
            drop(g);
            self.emit_snapshot();
            return Ok(self.get_snapshot());
        }
        match g.voice_recorder.handle_mic_click() {
            crate::voice::MicClick::Started => {
                g.voice_recording = true;
            }
            crate::voice::MicClick::Error(e) => return Err(e),
            crate::voice::MicClick::Busy => return Err("Микрофон занят".into()),
            other => {
                g.voice_recording = g.voice_recorder.on_air();
                let _ = other;
            }
        }
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn stop_voice_preview(&self) -> Result<SnapshotDto, String> {
        {
            let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if g.voice_recorder.on_air() {
                let _ = g.voice_recorder.handle_mic_click();
            }
            g.voice_recording = false;
        }
        for _ in 0..80 {
            {
                let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
                let _ = g.voice_recorder.poll();
                if g.voice_recorder.has_ready() {
                    break;
                }
                if let Some(e) = g.voice_recorder.take_error() {
                    return Err(e);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let (path, duration) = g
            .voice_recorder
            .take_ready()
            .ok_or_else(|| "Запись не готова".to_string())?;
        g.voice_preview_path = Some(path.display().to_string());
        g.voice_preview_duration = Some(duration);
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn cancel_voice_preview(&self) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(p) = g.voice_preview_path.take() {
            let _ = std::fs::remove_file(p);
        }
        g.voice_preview_duration = None;
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn read_voice_file(&self, path: String) -> Result<String, String> {
        let p = PathBuf::from(path.trim());
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if !g.voice_file_allowed(&p) {
            return Err("Недопустимый путь голосового".into());
        }
        drop(g);
        let data = std::fs::read(&p).map_err(|e| format!("не удалось прочитать WAV: {e}"))?;
        const MAX: usize = 32 * 1024 * 1024;
        if data.len() > MAX {
            return Err("Голосовой файл слишком большой".into());
        }
        Ok(b64_encode(&data))
    }

    pub fn send_voice_preview(&self) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let path = g
            .voice_preview_path
            .take()
            .ok_or_else(|| "Нет записи для отправки".to_string())?;
        let duration = g.voice_preview_duration.take().unwrap_or(1.0);
        self.dispatch_voice_locked(&mut g, path, duration)?;
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn stop_voice_send(&self) -> Result<SnapshotDto, String> {
        let snap = self.stop_voice_preview()?;
        if snap.voice_preview_path.is_some() {
            self.send_voice_preview()
        } else {
            Ok(snap)
        }
    }

    fn dispatch_voice_locked(
        &self,
        g: &mut Inner,
        path: String,
        duration: f32,
    ) -> Result<(), String> {
        let chat = g.selected_chat.clone();
        if chat.is_empty() {
            return Err("Выберите чат".into());
        }
        let local = g.local_peer_id.ok_or("нет peer")?;
        let nick = g.local_nickname.clone();
        let mid = new_message_id();
        let mut tid = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut tid);
        let tid_hex = transfer_id_to_hex(&tid);
        let staged = g.stage_outgoing_voice_wav(&tid, std::path::Path::new(&path));
        let msg_voice = crate::protocol::VoiceMeta {
            transfer_id: tid_hex.clone(),
            duration_secs: duration,
        };
        if let Some(gid) = group::parse_group_thread_key(&chat) {
            let gid = gid.to_string();
            let Some(group) = g.groups.get(&gid).cloned() else {
                return Err("Группа не найдена".into());
            };
            let members = group.member_peer_ids();
            let msg = ChatMessage {
                id: mid.clone(),
                sender_id: local.to_string(),
                sender_name: nick.clone(),
                recipient_id: None,
                text: String::new(),
                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                delivery: OutgoingDeliveryStatus::Pending,
                voice: Some(msg_voice),
                file: None,
                group_id: Some(gid.clone()),
            };
            g.messages.lock().entry(chat).or_default().push(msg);
            g.messages.mark_dirty();
            g.persist_journal();
            if std::fs::read(&staged).ok().is_some_and(|bytes| {
                let packed = crate::wire_compress::pack_voice(&bytes);
                crate::offline_mail::split_voice_for_offline(&tid, &packed).is_some()
            }) {
                g.outbox_entries.push(OutboxEntry::GroupVoice {
                    group_id: gid.clone(),
                    message_id: mid.clone(),
                    transfer_id: tid_hex.clone(),
                    duration_secs: duration,
                    voice_path: staged.clone(),
                    members: members.iter().map(|p| p.to_string()).collect(),
                });
                g.persist_outbox();
                g.publish_outbox_to_dht();
            }
            for pid in &members {
                if *pid != local {
                    g.ensure_peer_routed(*pid);
                }
            }
            if let Some(tx) = &g.command_tx {
                for pid in &members {
                    if *pid != local {
                        let _ = tx.try_send(UICommand::EnsureChatSession(*pid));
                        let _ = tx.try_send(UICommand::SearchPeer(*pid));
                    }
                }
                let _ = tx.try_send(UICommand::SendGroupMessage {
                    sender_name: nick,
                    text: String::new(),
                    group_id: gid.clone(),
                    members: members.clone(),
                    message_id: Some(mid.clone()),
                    is_retry: false,
                    voice_path: Some(staged.clone()),
                    voice_duration_secs: duration,
                    voice_transfer_id: Some(tid),
                    voice_only_members: Vec::new(),
                });
            }
            if !g
                .pending_group_voices
                .iter()
                .any(|p| p.message_id == mid)
            {
                g.pending_group_voices.push(PendingGroupVoice {
                    group_id: gid,
                    members,
                    path: staged,
                    duration_secs: duration,
                    message_id: mid,
                    transfer_id: tid,
                    last_attempt: Instant::now(),
                    attempts: 0,
                });
            }
        } else {
            let peer: PeerId = chat.parse().map_err(|_| "Выберите чат")?;
            let msg = ChatMessage {
                id: mid.clone(),
                sender_id: local.to_string(),
                sender_name: nick.clone(),
                recipient_id: Some(chat.clone()),
                text: String::new(),
                timestamp: chrono::Local::now().format("%H:%M:%S").to_string(),
                delivery: OutgoingDeliveryStatus::Pending,
                voice: Some(msg_voice),
                file: None,
                group_id: None,
            };
            g.messages.lock().entry(chat).or_default().push(msg);
            g.messages.mark_dirty();
            g.persist_journal();
            g.ensure_peer_routed(peer);
            if std::fs::read(&staged).ok().is_some_and(|bytes| {
                let packed = crate::wire_compress::pack_voice(&bytes);
                crate::offline_mail::split_voice_for_offline(&tid, &packed).is_some()
            }) {
                g.outbox_entries.push(OutboxEntry::DirectVoice {
                    peer: peer.to_string(),
                    message_id: mid.clone(),
                    transfer_id: tid_hex.clone(),
                    duration_secs: duration,
                    voice_path: staged.clone(),
                });
                g.persist_outbox();
                g.publish_outbox_to_dht();
            }
            if let Some(tx) = &g.command_tx {
                let _ = tx.try_send(UICommand::EnsureChatSession(peer));
                let _ = tx.try_send(UICommand::SendVoiceMessage {
                    sender_name: nick,
                    recipient: peer,
                    path: staged,
                    duration_secs: duration,
                    message_id: mid,
                    transfer_id: tid,
                    is_retry: false,
                });
            }
        }
        Ok(())
    }

    pub fn create_group(
        &self,
        name: String,
        member_peer_ids: Vec<String>,
    ) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let local = g.local_peer_id.ok_or("нет peer")?;
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err("Укажите название группы".into());
        }
        let mut members = vec![GroupMember {
            peer_id: local.to_string(),
            display_name: g.local_nickname.clone(),
        }];
        let mut extra: Vec<PeerId> = Vec::new();
        for raw in member_peer_ids {
            let Some(pid) = parse_peer_id_loose(&raw) else {
                return Err(format!("Неверный PeerId: {raw}"));
            };
            if pid == local || extra.contains(&pid) {
                continue;
            }
            extra.push(pid);
            let display = g
                .known_peers
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| pid.to_string().chars().take(12).collect());
            members.push(GroupMember {
                peer_id: pid.to_string(),
                display_name: display,
            });
        }
        for pid in &extra {
            g.ensure_peer_routed(*pid);
        }
        members = dedupe_members(members);
        let mls = !extra.is_empty() && extra.iter().all(|pid| crate::network::peer_has_mls(*pid));
        let id = group::new_group_id();
        let group = GroupChat {
            id: id.clone(),
            name,
            creator_id: local.to_string(),
            members: members.clone(),
            created_at: chrono::Local::now()
                .format("%Y-%m-%d %H:%M:%S")
                .to_string(),
            version: 1,
            mls,
        };
        if mls {
            let peer = local.to_string();
            if g.group_mls.snapshot().is_none() {
                g.group_mls = crate::group_mls::GroupMls::open(&peer, None);
            }
            g.group_mls
                .ensure_group(&id)
                .map_err(|e| e.to_string())?;
        }
        g.groups.insert(id.clone(), group.clone());
        g.selected_chat = group_thread_key(&id);
        g.persist_vault();
        g.broadcast_group_sync(&group);
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn join_group(&self, link: String) -> Result<SnapshotDto, String> {
        let mut group = parse_invite_link(&link).ok_or("Неверная ссылка группы")?;
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let local = g.local_peer_id.ok_or("нет peer")?;
        if !group.members.iter().any(|m| m.peer_id == local.to_string()) {
            group.members.push(GroupMember {
                peer_id: local.to_string(),
                display_name: g.local_nickname.clone(),
            });
        }
        group.members = dedupe_members(group.members);
        g.left_groups.remove(&group.id);
        g.selected_chat = group_thread_key(&group.id);
        g.groups.insert(group.id.clone(), group.clone());
        if group.mls {
            if let (Ok(body), Ok(creator)) = (
                g.group_mls.key_package(),
                group.creator_id.parse::<PeerId>(),
            ) {
                if let Some(tx) = &g.command_tx {
                    let _ = tx.try_send(UICommand::SendMlsKeyPackage {
                        recipient: creator,
                        group_id: group.id.clone(),
                        body,
                    });
                }
            }
        }
        g.persist_vault();
        g.broadcast_group_sync(&group);
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn invite_to_group(
        &self,
        group_id: String,
        member_peer_ids: Vec<String>,
    ) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let local = g.local_peer_id.ok_or("нет peer")?;
        let gid = group_id
            .strip_prefix("group:")
            .unwrap_or(group_id.as_str())
            .to_string();
        if g.left_groups.contains(&gid) {
            return Err("Вы не в этой группе".into());
        }
        let already: HashSet<String> = g
            .groups
            .get(&gid)
            .ok_or("Группа не найдена")?
            .members
            .iter()
            .map(|m| m.peer_id.clone())
            .collect();
        let mut newcomers: Vec<GroupMember> = Vec::new();
        for pid_str in member_peer_ids {
            let pid = parse_peer_id_loose(&pid_str).ok_or("Неверный PeerId контакта")?;
            let canonical = pid.to_string();
            if pid == local || already.contains(&canonical) {
                continue;
            }
            if g.groups.get(&gid).is_some_and(|gr| gr.mls)
                && !crate::network::peer_has_mls(pid)
            {
                return Err("Этот контакт не объявил MLS. В такую группу его не добавить.".into());
            }
            if newcomers.iter().any(|m| m.peer_id == canonical) {
                continue;
            }
            let display = g
                .known_peers
                .get(&pid)
                .cloned()
                .unwrap_or_else(|| canonical.chars().take(12).collect());
            newcomers.push(GroupMember {
                peer_id: canonical,
                display_name: display,
            });
            g.ensure_peer_routed(pid);
        }
        if newcomers.is_empty() {
            return Err("Выберите контакты, которых ещё нет в группе".into());
        }
        let added = newcomers.len();
        let group = {
            let group = g.groups.get_mut(&gid).ok_or("Группа не найдена")?;
            group.members.extend(newcomers);
            group.members = dedupe_members(std::mem::take(&mut group.members));
            if group.creator_id == local.to_string() {
                group.version = group::next_group_version(group.version);
            }
            group.clone()
        };
        g.add_status(format!(
            "В группу «{}» приглашено: {added}",
            group.name
        ));
        g.persist_vault();
        g.broadcast_group_sync(&group);
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn rename_group(&self, group_id: String, name: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let gid = group_id
            .strip_prefix("group:")
            .unwrap_or(group_id.as_str())
            .to_string();
        let trimmed = name.trim().to_string();
        if trimmed.is_empty() {
            return Err("Имя пустое".into());
        }
        {
            let group = g.groups.get_mut(&gid).ok_or("Группа не найдена")?;
            group.name = trimmed;
        }
        g.persist_vault();
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn leave_group(&self, group_id: String) -> Result<SnapshotDto, String> {
        let mut g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let local = g.local_peer_id.ok_or("нет peer")?;
        let gid = group_id
            .strip_prefix("group:")
            .unwrap_or(group_id.as_str())
            .to_string();
        let group = g.groups.get(&gid).cloned().ok_or("Группа не найдена")?;
        let me = local.to_string();
        let notify: Vec<PeerId> = group
            .member_peer_ids()
            .into_iter()
            .filter(|p| *p != local)
            .collect();
        let is_creator = group.creator_id == me;
        let tx = g.command_tx.clone();
        if let Some(tx) = tx {
            if is_creator {
                let _ = tx.try_send(UICommand::SendGroupDelete {
                    group_id: gid.clone(),
                    recipients: notify,
                });
            } else {
                let _ = tx.try_send(UICommand::SendGroupLeave {
                    group_id: gid.clone(),
                    peer_id: me.clone(),
                    recipients: notify.clone(),
                });
                let mut updated = group.clone();
                updated.members.retain(|m| m.peer_id != me);
                if !updated.members.is_empty() {
                    g.broadcast_group_sync(&updated);
                }
            }
        }
        g.left_groups.insert(gid.clone());
        g.group_mls.forget(&gid);
        g.groups.remove(&gid);
        g.outbox_entries.retain(|e| match e {
            OutboxEntry::GroupMessage { group_id, .. }
            | OutboxEntry::GroupVoice { group_id, .. }
            | OutboxEntry::GroupFile { group_id, .. }
            | OutboxEntry::GroupSync { group_id, .. } => group_id != &gid,
            _ => true,
        });
        g.pending_group_voices.retain(|p| p.group_id != gid);
        g.pending_group_files.retain(|p| p.group_id != gid);
        g.persist_outbox();
        let thread = group_thread_key(&gid);
        let msgs = g.messages.lock().remove(&thread).unwrap_or_default();
        let ids: Vec<String> = msgs.iter().map(|m| m.id.clone()).collect();
        g.unlink_cached_files(&msgs);
        g.messages.mark_deleted(ids);
        g.messages.mark_dirty();
        g.persist_journal();
        if g.selected_chat == thread {
            g.selected_chat.clear();
        }
        g.persist_vault();
        drop(g);
        self.emit_snapshot();
        Ok(self.get_snapshot())
    }

    pub fn prepare_quit(&self) {
        let (items, tx_opt) = {
            let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            g.persist_journal();
            g.persist_outbox();
            g.persist_offline_pending();
            g.persist_vault();
            (g.build_offline_publish_items(), g.command_tx.clone())
        };
        if items.is_empty() {
            return;
        }
        let Some(tx) = tx_opt else {
            return;
        };
        let n = items.len();
        let (ack_tx, ack_rx) = std_mpsc::channel();
        self.tokio_handle.spawn(async move {
            let _ = tx
                .send(UICommand::PublishOfflineOutbox {
                    items,
                    ack: Some(ack_tx),
                })
                .await;
        });
        match ack_rx.recv_timeout(Duration::from_secs(20)) {
            Ok(true) => info!("VOID: exit — outbox ({n}) сдан в relay/DHT"),
            Ok(false) => warn!(
                "VOID: exit — handoff outbox ({n}) не подтверждён, останется в outbox.bin"
            ),
            Err(_) => warn!(
                "VOID: exit — timeout ожидания handoff outbox ({n}), останется в outbox.bin"
            ),
        }
    }

    pub fn has_pending_outbox(&self) -> bool {
        !self
            .inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .outbox_entries
            .is_empty()
    }
}

impl Default for VoidRuntime {
    fn default() -> Self {
        Self::new()
    }
}

fn update_delivery(
    messages: &SharedChatMessages,
    chat_id: &str,
    message_id: &str,
    status: OutgoingDeliveryStatus,
) {
    let mut map = messages.lock();
    if let Some(list) = map.get_mut(chat_id) {
        if let Some(m) = list.iter_mut().find(|m| m.id == message_id) {
            m.delivery = status;
            drop(map);
            messages.mark_dirty();
            return;
        }
    }
    // PeerId в событии мог не совпасть с ключом треда — ищем по id.
    for list in map.values_mut() {
        if let Some(m) = list.iter_mut().find(|m| m.id == message_id) {
            m.delivery = status;
            drop(map);
            messages.mark_dirty();
            return;
        }
    }
}

fn parse_transfer_id(hex: &str) -> Result<[u8; 16], String> {
    crate::protocol::transfer_id_from_hex(hex).ok_or_else(|| "Неверный transfer_id".into())
}

/// Tiny hex helper without extra crate.
mod hex {
    pub fn encode(bytes: [u8; 16]) -> String {
        bytes.iter().map(|b| format!("{:02x}", b)).collect()
    }
}





