//! Протокол чата `/void/chat/1.0.0`: Hello, E2EE-пакеты. Кодирование — `wire`.

use libp2p_identity::PeerId;
use multiaddr::Multiaddr;
use rand::RngCore;
use serde::{Deserialize, Serialize};

use void_session::crypto;
use void_session::group::{self, GroupMember};
use void_session::hello::{sign_hello_pq, sign_hello_transport_binding};
pub use void_session::mailbox_query::{
    mailbox_query_message, mailbox_query_now, sign_mailbox_query, ChallengeBook,
};

pub use void_session::hello::{
    hello_bind_ok, hello_pq_ok, verify_hello_transport_binding, void_hello_signing_public_key,
    void_peer_transport_public_key, HelloBind, HELLO_CAP_CBOR, HELLO_CAP_HEADER_AAD,
    HELLO_CAP_HEADER_ENC, HELLO_CAP_MLS, HELLO_CAP_PQ, HELLO_CAP_QUEUES, HELLO_CAPS,
    HELLO_FRESHNESS_SECS,
};

const MAX_CHAT_FILE_BYTES: u64 = 512 * 1024 * 1024;

/// Статус доставки исходящего сообщения (галочки в UI).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum OutgoingDeliveryStatus {
    /// ○ — в очереди / ожидает подтверждения доставки.
    #[default]
    Pending,
    /// ✓ — доставлено на устройство собеседника.
    Delivered,
    /// ✓✓ — прочитано.
    Read,
}

/// Метаданные голосового сообщения (аудио передаётся отдельным file-transfer).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VoiceMeta {
    /// 32 hex-символа (16 байт transfer_id).
    pub transfer_id: String,
    pub duration_secs: f32,
}

/// Файл в чате (байты идут file-transfer, в пузырьке — имя и локальный путь).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FileMeta {
    pub transfer_id: String,
    pub filename: String,
    pub size: u64,
    /// Локальный путь после приёма/отправки. На провод не уходит (очищается при разборе).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_path: Option<String>,
    /// 64 hex BLAKE2b-512 (первые 32 байта). Пусто у живой передачи: там хэш в Offer.
    /// Офлайн-файл обязан нести его, получатель сверяет до записи на диск.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
}

pub fn transfer_id_to_hex(tid: &[u8; 16]) -> String {
    tid.iter().map(|b| format!("{:02x}", b)).collect()
}

pub fn transfer_id_from_hex(hex: &str) -> Option<[u8; 16]> {
    let hex = hex.trim();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        let hi = chunk[0] as char;
        let lo = chunk[1] as char;
        let byte = hi.to_digit(16)? as u8 * 16 + lo.to_digit(16)? as u8;
        out[i] = byte;
    }
    Some(out)
}

/// Уникальный transfer_id file-transfer для каждого участника группы (один base id в UI).
pub fn per_peer_voice_transfer_id(base: &[u8; 16], peer: PeerId) -> [u8; 16] {
    use blake2::digest::{Digest, FixedOutput};
    let mut h = blake2::Blake2b::<blake2::digest::consts::U16>::new();
    h.update(b"VOID_GROUP_VOICE_V1");
    h.update(base);
    h.update(peer.to_bytes());
    h.finalize_fixed().into()
}

fn validate_file_meta(f: &FileMeta) -> bool {
    f.transfer_id.len() == 32
        && f.transfer_id.chars().all(|c| c.is_ascii_hexdigit())
        && !f.filename.is_empty()
        && f.filename.len() <= 256
        && !f.filename.contains('/')
        && !f.filename.contains('\\')
        && f.size <= MAX_CHAT_FILE_BYTES
        && (f.sha256.is_empty()
            || (f.sha256.len() == 64 && f.sha256.chars().all(|c| c.is_ascii_hexdigit())))
}

fn validate_voice_meta(v: &VoiceMeta) -> bool {
    v.transfer_id.len() == 32
        && v.transfer_id.chars().all(|c| c.is_ascii_hexdigit())
        && v.duration_secs > 0.0
        && v.duration_secs.is_finite()
        && v.duration_secs <= 60.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatMessage {
    #[serde(default)]
    pub id: String,
    pub sender_id: String,
    pub sender_name: String,
    pub recipient_id: Option<String>,
    pub text: String,
    pub timestamp: String,
    /// Только для исходящих: ○ / ✓ / ✓✓.
    #[serde(default)]
    pub delivery: OutgoingDeliveryStatus,
    /// Голосовое сообщение: аудио по `transfer_id` в file sub-протоколе.
    #[serde(default)]
    pub voice: Option<VoiceMeta>,
    /// Файл в ленте чата (как голосовое: пузырёк + file-transfer).
    #[serde(default)]
    pub file: Option<FileMeta>,
    /// Групповой чат: 32 hex-символа id группы.
    #[serde(default)]
    pub group_id: Option<String>,
}

pub fn new_message_id() -> String {
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

const MAX_MESSAGE_ID_BYTES: usize = 64;
const MAX_DELETE_IDS: usize = 256;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatDeleteCommand {
    kind: String,
    message_ids: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatDeleteAck {
    kind: String,
    deleted: Vec<String>,
    missing: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatReadCommand {
    kind: String,
    message_ids: Vec<String>,
}

/// Подтверждение атомарной доставки голосового: получатель шлёт его ТОЛЬКО
/// после того, как файл полностью собран и его SHA-256 совпал с заявленным
/// (см. `apply_incoming_file_chunk`). Отправитель показывает голосовое в чате
/// не раньше, чем получит `ok: true` — без этого «доставлено» было фикцией
/// (чек-марка ставилась, как только сам отправитель дослал все чанки).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct VoiceAckCommand {
    kind: String,
    transfer_id: String,
    ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GroupSyncCommand {
    kind: String,
    group_id: String,
    group_name: String,
    creator_id: String,
    members: Vec<GroupMember>,
    /// Монотонная версия состава. Старые клиенты поле не шлют (0).
    #[serde(default)]
    version: u64,
    /// Подпись создателя над `group_id ‖ version ‖ name ‖ members`.
    #[serde(default)]
    sig: Vec<u8>,
    /// Protobuf identity, если PeerId создателя не identity-multihash.
    #[serde(default)]
    creator_pubkey_pb: Vec<u8>,
    /// Группа на MLS. Старый клиент поле не шлёт.
    #[serde(default)]
    mls: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GroupLeaveCommand {
    kind: String,
    group_id: String,
    peer_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct GroupDeleteCommand {
    kind: String,
    group_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct QueueGrantCommand {
    kind: String,
    queue_id: [u8; 32],
    write_token: [u8; 32],
    expiry: u64,
}

pub enum DecryptedChatFrame {
    Message(ChatMessage),
    Delete {
        message_ids: Vec<String>,
    },
    DeleteAck,
    Read {
        message_ids: Vec<String>,
    },
    Delivered {
        message_ids: Vec<String>,
    },
    GroupSync {
        group_id: String,
        group_name: String,
        creator_id: String,
        members: Vec<GroupMember>,
        version: u64,
        sig: Vec<u8>,
        creator_pubkey_pb: Vec<u8>,
        mls: bool,
    },
    GroupLeave {
        group_id: String,
        peer_id: String,
    },
    GroupDelete {
        group_id: String,
    },
    /// Итог проверки голосового файла на стороне получателя: `ok=true` — SHA-256
    /// совпал и файл сохранён; `ok=false` — целостность нарушена или сбой записи.
    VoiceAck {
        transfer_id: String,
        ok: bool,
    },
    /// Секрет записи в очередь контакта. В ленту чата не попадает.
    QueueGrant {
        queue_id: [u8; 32],
        write_token: [u8; 32],
        expiry: u64,
    },
}

/// Лимиты JSON чата после `decrypt_payload` (защита от DoS по памяти).
const MAX_CHAT_JSON_BYTES: usize = 64 * 1024;
const MAX_CHAT_SENDER_ID_BYTES: usize = 512;
const MAX_CHAT_SENDER_NAME_BYTES: usize = 256;
const MAX_CHAT_TEXT_BYTES: usize = 16 * 1024;
const MAX_CHAT_TIMESTAMP_BYTES: usize = 64;


fn wire_peer(peer: PeerId) -> void_onion::PeerId {
    void_onion::PeerId::from_bytes(&peer.to_bytes()).expect("peer id bytes")
}

fn wire_hops(hops: &[(PeerId, [u8; 32])]) -> Vec<(void_onion::PeerId, [u8; 32])> {
    hops.iter().map(|(p, k)| (wire_peer(*p), *k)).collect()
}

fn seal_onion_deliver(dest: PeerId, mail: &[u8]) -> anyhow::Result<Vec<u8>> {
    let pk = void_envelope::offline_mail::identity_offline_public(&dest)
        .ok_or_else(|| anyhow::anyhow!("onion seal: no identity key"))?;
    void_onion::seal_deliver(pk.as_bytes(), mail)
}

fn validate_message_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_MESSAGE_ID_BYTES
}

fn validate_delete_ids(ids: &[String]) -> bool {
    !ids.is_empty() && ids.len() <= MAX_DELETE_IDS && ids.iter().all(|id| validate_message_id(id))
}

pub fn is_delete_command_json(plaintext: &[u8]) -> bool {
    delete_command_message_ids(plaintext).is_some()
}

pub fn delete_command_message_ids(plaintext: &[u8]) -> Option<Vec<String>> {
    if plaintext.first() != Some(&b'{') {
        return None;
    }
    let cmd = serde_json::from_slice::<ChatDeleteCommand>(plaintext).ok()?;
    if cmd.kind == "delete" && validate_delete_ids(&cmd.message_ids) {
        Some(cmd.message_ids)
    } else {
        None
    }
}

pub fn read_command_message_ids(plaintext: &[u8]) -> Option<Vec<String>> {
    if plaintext.first() != Some(&b'{') {
        return None;
    }
    let cmd = serde_json::from_slice::<ChatReadCommand>(plaintext).ok()?;
    if cmd.kind == "read" && validate_delete_ids(&cmd.message_ids) {
        Some(cmd.message_ids)
    } else {
        None
    }
}

pub fn is_read_command_json(plaintext: &[u8]) -> bool {
    read_command_message_ids(plaintext).is_some()
}

pub fn build_read_receipt_json(message_ids: &[String]) -> Option<Vec<u8>> {
    if message_ids.is_empty() || !validate_delete_ids(message_ids) {
        return None;
    }
    let cmd = ChatReadCommand {
        kind: "read".into(),
        message_ids: message_ids.to_vec(),
    };
    serde_json::to_vec(&cmd).ok()
}

pub fn delivered_command_message_ids(plaintext: &[u8]) -> Option<Vec<String>> {
    if plaintext.first() != Some(&b'{') {
        return None;
    }
    let cmd = serde_json::from_slice::<ChatReadCommand>(plaintext).ok()?;
    if cmd.kind == "delivered" && validate_delete_ids(&cmd.message_ids) {
        Some(cmd.message_ids)
    } else {
        None
    }
}

pub fn is_delivered_command_json(plaintext: &[u8]) -> bool {
    delivered_command_message_ids(plaintext).is_some()
}

pub fn build_delivered_receipt_json(message_ids: &[String]) -> Option<Vec<u8>> {
    if message_ids.is_empty() || !validate_delete_ids(message_ids) {
        return None;
    }
    let cmd = ChatReadCommand {
        kind: "delivered".into(),
        message_ids: message_ids.to_vec(),
    };
    serde_json::to_vec(&cmd).ok()
}

pub fn build_voice_ack_json(transfer_id: &str, ok: bool) -> Option<Vec<u8>> {
    let tid = transfer_id_from_hex(transfer_id)?;
    let cmd = VoiceAckCommand {
        kind: "voice_ack".into(),
        transfer_id: transfer_id_to_hex(&tid),
        ok,
    };
    serde_json::to_vec(&cmd).ok()
}

pub fn chat_message_id_from_json(plaintext: &[u8]) -> Option<String> {
    if plaintext.first() != Some(&b'{') {
        return None;
    }
    let msg: ChatMessage = serde_json::from_slice(plaintext).ok()?;
    if validate_message_id(&msg.id) {
        Some(msg.id)
    } else {
        None
    }
}

pub fn parse_decrypted_chat_frame(plaintext: &[u8]) -> Option<DecryptedChatFrame> {
    if plaintext.len() > MAX_CHAT_JSON_BYTES {
        return None;
    }
    if plaintext.first() != Some(&b'{') {
        return None;
    }
    if let Ok(ack) = serde_json::from_slice::<ChatDeleteAck>(plaintext) {
        if ack.kind == "delete_ack"
            && ack.deleted.len() <= MAX_DELETE_IDS
            && ack.missing.len() <= MAX_DELETE_IDS
            && ack
                .deleted
                .iter()
                .chain(ack.missing.iter())
                .all(|id| validate_message_id(id))
        {
            return Some(DecryptedChatFrame::DeleteAck);
        }
    }
    if let Ok(cmd) = serde_json::from_slice::<ChatDeleteCommand>(plaintext) {
        if cmd.kind == "delete" && validate_delete_ids(&cmd.message_ids) {
            return Some(DecryptedChatFrame::Delete {
                message_ids: cmd.message_ids,
            });
        }
    }
    if let Ok(cmd) = serde_json::from_slice::<ChatReadCommand>(plaintext) {
        if cmd.kind == "read" && validate_delete_ids(&cmd.message_ids) {
            return Some(DecryptedChatFrame::Read {
                message_ids: cmd.message_ids,
            });
        }
        if cmd.kind == "delivered" && validate_delete_ids(&cmd.message_ids) {
            return Some(DecryptedChatFrame::Delivered {
                message_ids: cmd.message_ids,
            });
        }
    }
    if let Ok(cmd) = serde_json::from_slice::<VoiceAckCommand>(plaintext) {
        if cmd.kind == "voice_ack" && transfer_id_from_hex(&cmd.transfer_id).is_some() {
            return Some(DecryptedChatFrame::VoiceAck {
                transfer_id: cmd.transfer_id.to_ascii_lowercase(),
                ok: cmd.ok,
            });
        }
    }
    if let Ok(cmd) = serde_json::from_slice::<GroupSyncCommand>(plaintext) {
        if cmd.kind == "group_sync"
            && group::validate_group_id(&cmd.group_id)
            && !cmd.group_name.is_empty()
            && cmd.group_name.len() <= 128
            && !cmd.creator_id.is_empty()
            && cmd.members.len() <= 256
        {
            return Some(DecryptedChatFrame::GroupSync {
                group_id: cmd.group_id,
                group_name: cmd.group_name,
                creator_id: cmd.creator_id,
                members: cmd.members,
                version: cmd.version,
                sig: cmd.sig,
                creator_pubkey_pb: cmd.creator_pubkey_pb,
                mls: cmd.mls,
            });
        }
    }
    if let Ok(cmd) = serde_json::from_slice::<GroupLeaveCommand>(plaintext) {
        if cmd.kind == "group_leave"
            && group::validate_group_id(&cmd.group_id)
            && !cmd.peer_id.is_empty()
            && cmd.peer_id.len() <= MAX_CHAT_SENDER_ID_BYTES
        {
            return Some(DecryptedChatFrame::GroupLeave {
                group_id: cmd.group_id,
                peer_id: cmd.peer_id,
            });
        }
    }
    if let Ok(cmd) = serde_json::from_slice::<GroupDeleteCommand>(plaintext) {
        if cmd.kind == "group_delete" && group::validate_group_id(&cmd.group_id) {
            return Some(DecryptedChatFrame::GroupDelete {
                group_id: cmd.group_id,
            });
        }
    }
    if let Ok(cmd) = serde_json::from_slice::<QueueGrantCommand>(plaintext) {
        if cmd.kind == "queue_grant"
            && cmd.queue_id != [0u8; 32]
            && cmd.write_token != [0u8; 32]
            && cmd.expiry > 0
        {
            return Some(DecryptedChatFrame::QueueGrant {
                queue_id: cmd.queue_id,
                write_token: cmd.write_token,
                expiry: cmd.expiry,
            });
        }
    }
    parse_decrypted_chat_json(plaintext).map(DecryptedChatFrame::Message)
}

pub fn build_queue_grant_json(
    queue_id: [u8; 32],
    write_token: [u8; 32],
    expiry: u64,
) -> Option<Vec<u8>> {
    if queue_id == [0u8; 32] || write_token == [0u8; 32] || expiry == 0 {
        return None;
    }
    serde_json::to_vec(&QueueGrantCommand {
        kind: "queue_grant".into(),
        queue_id,
        write_token,
        expiry,
    })
    .ok()
}

pub fn build_group_leave_json(group_id: &str, peer_id: &str) -> Option<Vec<u8>> {
    if !group::validate_group_id(group_id) || peer_id.is_empty() || peer_id.len() > 512 {
        return None;
    }
    let cmd = GroupLeaveCommand {
        kind: "group_leave".into(),
        group_id: group_id.to_string(),
        peer_id: peer_id.to_string(),
    };
    serde_json::to_vec(&cmd).ok()
}

pub fn build_group_delete_json(group_id: &str) -> Option<Vec<u8>> {
    if !group::validate_group_id(group_id) {
        return None;
    }
    let cmd = GroupDeleteCommand {
        kind: "group_delete".into(),
        group_id: group_id.to_string(),
    };
    serde_json::to_vec(&cmd).ok()
}

pub fn build_group_sync_json(
    transport: Option<&libp2p_identity::Keypair>,
    group_id: &str,
    group_name: &str,
    creator_id: &str,
    version: u64,
    members: &[GroupMember],
    mls: bool,
) -> Option<Vec<u8>> {
    if !group::validate_group_id(group_id)
        || group_name.is_empty()
        || group_name.len() > 128
        || creator_id.is_empty()
        || members.is_empty()
        || members.len() > 256
    {
        return None;
    }
    let (sig, creator_pubkey_pb) = match transport {
        Some(kp) if kp.public().to_peer_id().to_string() == creator_id && version > 0 => {
            let msg = group::group_sync_signed_bytes(group_id, version, group_name, members, mls);
            let sig = kp.sign(&msg).ok()?;
            let pb = if void_peer_transport_public_key(kp.public().to_peer_id()).is_some() {
                Vec::new()
            } else {
                kp.public().encode_protobuf()
            };
            (sig, pb)
        }
        _ => (Vec::new(), Vec::new()),
    };
    let cmd = GroupSyncCommand {
        kind: "group_sync".into(),
        group_id: group_id.to_string(),
        group_name: group_name.to_string(),
        creator_id: creator_id.to_string(),
        members: members.to_vec(),
        version,
        sig,
        creator_pubkey_pb,
        mls,
    };
    serde_json::to_vec(&cmd).ok()
}

pub fn verify_group_sync_signature(
    group_id: &str,
    creator_id: &str,
    version: u64,
    name: &str,
    members: &[GroupMember],
    sig: &[u8],
    creator_pubkey_pb: &[u8],
    mls: bool,
) -> bool {
    if sig.is_empty() || version == 0 || sig.len() > 256 || creator_pubkey_pb.len() > 4096 {
        return false;
    }
    let Ok(creator) = creator_id.parse::<PeerId>() else {
        return false;
    };
    let Some(pubkey) = void_hello_signing_public_key(creator, creator_pubkey_pb) else {
        return false;
    };
    let msg = group::group_sync_signed_bytes(group_id, version, name, members, mls);
    pubkey.verify(&msg, sig)
}

pub fn build_delete_ack_json(deleted: &[String], missing: &[String]) -> Option<Vec<u8>> {
    if deleted.len() + missing.len() > MAX_DELETE_IDS {
        return None;
    }
    if !deleted
        .iter()
        .chain(missing.iter())
        .all(|id| validate_message_id(id))
    {
        return None;
    }
    let ack = ChatDeleteAck {
        kind: "delete_ack".into(),
        deleted: deleted.to_vec(),
        missing: missing.to_vec(),
    };
    serde_json::to_vec(&ack).ok()
}

/// Разбор JSON чата после DR: верхняя граница буфера и длины полей.
pub fn parse_decrypted_chat_json(plaintext: &[u8]) -> Option<ChatMessage> {
    if plaintext.len() > MAX_CHAT_JSON_BYTES {
        return None;
    }
    if plaintext.first() != Some(&b'{') {
        return None;
    }
    let mut msg: ChatMessage = serde_json::from_slice(plaintext).ok()?;
    if !msg.id.is_empty() && !validate_message_id(&msg.id) {
        return None;
    }
    if msg.sender_id.len() > MAX_CHAT_SENDER_ID_BYTES
        || msg.sender_name.len() > MAX_CHAT_SENDER_NAME_BYTES
        || msg.text.len() > MAX_CHAT_TEXT_BYTES
        || msg.timestamp.len() > MAX_CHAT_TIMESTAMP_BYTES
    {
        return None;
    }
    if let Some(ref voice) = msg.voice {
        if !validate_voice_meta(voice) {
            return None;
        }
    }
    if let Some(ref mut file) = msg.file {
        if !validate_file_meta(file) {
            return None;
        }
        // Чужой local_path с провода не принимаем.
        file.local_path = None;
    }
    if msg.text.is_empty() && msg.voice.is_none() && msg.file.is_none() {
        return None;
    }
    if let Some(ref r) = msg.recipient_id {
        if r.len() > MAX_CHAT_SENDER_ID_BYTES {
            return None;
        }
    }
    if let Some(ref gid) = msg.group_id {
        if !group::validate_group_id(gid) {
            return None;
        }
    }
    Some(msg)
}

const MAX_BOOTSTRAP_GOSSIP_ADDRS: usize = 32;
const MAX_BOOTSTRAP_ADDR_LEN: usize = 512;

/// Проверяет список bootstrap multiaddr из gossip-обмена между участниками.
pub fn validate_bootstrap_gossip_addrs(addrs: &[String]) -> Option<Vec<String>> {
    if addrs.is_empty() || addrs.len() > MAX_BOOTSTRAP_GOSSIP_ADDRS {
        return None;
    }
    let mut out = Vec::new();
    for s in addrs {
        let t = s.trim();
        if t.is_empty() || t.len() > MAX_BOOTSTRAP_ADDR_LEN {
            continue;
        }
        if let Ok(ma) = t.parse::<Multiaddr>() {
            if let Some(c) = canonicalize_bootstrap_ma(&ma) {
                let normalized = c.to_string();
                if !out.contains(&normalized) {
                    out.push(normalized);
                }
            }
        }
    }
    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

/// Публичный onion-hop соседней VOID-ноды (gossip / каталог bootstrap).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OnionHopHint {
    #[serde(default)]
    pub peer_id: String,
    #[serde(default)]
    pub pk_hex: String,
    #[serde(default)]
    pub addrs: Vec<String>,
    #[serde(default)]
    pub sig_hex: String,
    #[serde(default)]
    pub epoch: u64,
    #[serde(default)]
    pub not_after: u64,
    #[serde(default)]
    pub operator: String,
    #[serde(default)]
    pub sig2_hex: String,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_zero_32(v: &[u8; 32]) -> bool {
    *v == [0u8; 32]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum V1Packet {
    Hello {
        public_key: [u8; 32],
        ephemeral_key: [u8; 32],
        /// Подпись Ed25519 (libp2p identity): v2 — bind + `ts` + `nonce`; v1 — без них (старые клиенты).
        #[serde(default, with = "serde_bytes")]
        transport_sig: Vec<u8>,
        /// Если PeerId не identity-multihash: protobuf `PublicKey` для проверки подписи.
        #[serde(default, with = "serde_bytes")]
        transport_pubkey_pb: Vec<u8>,
        /// Возможности клиента (`HELLO_CAP_*`). С v3 входят в подпись.
        #[serde(default)]
        caps: u32,
        /// Unix-секунды. Старые клиенты шлют 0 — принимается по подписи v1.
        #[serde(default)]
        ts: u64,
        /// Случайные 16 байт; вместе с `ts` входят в подпись v2.
        #[serde(default)]
        nonce: [u8; 16],
        /// ML-KEM-768 encapsulation key. Пусто, если бит PQ не объявлен.
        #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
        kem_ek: Vec<u8>,
        /// ML-KEM ciphertext ответа. Пусто в первом Hello.
        #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
        kem_ct: Vec<u8>,
        /// Подпись v4 над bind и байтами KEM. `transport_sig` остаётся v3.
        #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
        pq_sig: Vec<u8>,
    },
    /// Обмен известными VOID bootstrap-нодами между участниками (публичные multiaddr).
    BootstrapGossip {
        addrs: Vec<String>,
        /// Ключи onion hop'ов (`peer_id` + X25519 hex). Старые клиенты поле игнорируют.
        #[serde(default)]
        onion_keys: Vec<OnionHopHint>,
    },
    /// «Дозвонись ко мне через relay» — чинит асимметрию NAT (A→B есть, B→A нет).
    DialBack {
        /// Полные multiaddr вида `…/p2p/<relay>/p2p-circuit/p2p/<me>`.
        circuit_addrs: Vec<String>,
    },
    /// Store-and-forward: сохранить офлайн-почту для получателя (E2EE-конверты).
    OfflineMailboxStore {
        recipient: String,
        envelopes: Vec<void_envelope::offline_mail::OfflineEnvelope>,
    },
    /// Запросить одноразовый nonce на выдачу ящика `recipient`.
    MailboxChallengeRequest {
        recipient: String,
    },
    /// Ответ ноды: этот nonce и `ts` надо вернуть в `OfflineMailboxQuery`.
    MailboxChallenge {
        nonce: [u8; 32],
        ts: u64,
    },
    /// Запросить офлайн-почту.
    /// Нода `VOID_node` знает только `recipient` и сверяет его с TCP-пиром.
    /// Нули не пишем в кадр: лишние поля та нода не разбирает.
    OfflineMailboxQuery {
        recipient: String,
        /// Echo `MailboxChallenge.ts`. 0 — запрос без подписи.
        #[serde(default, skip_serializing_if = "is_zero_u64")]
        ts: u64,
        #[serde(default, skip_serializing_if = "is_zero_32")]
        nonce: [u8; 32],
        /// Ed25519 получателя над `VOID_MAILBOX_QUERY_v1`.
        #[serde(default, with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
        sig: Vec<u8>,
    },
    /// Ответ на OfflineMailboxQuery.
    OfflineMailboxDeliver {
        envelopes: Vec<void_envelope::offline_mail::OfflineEnvelope>,
    },
    /// Опубликовать X25519 prekey на bootstrap (для офлайн-seal без DHT/Hello).
    PrekeyPut {
        peer_id: String,
        public_key: [u8; 32],
        /// Unix-секунды, до которых prekey годен. 0 — старый клиент без срока.
        #[serde(default)]
        not_after: u64,
        /// Подпись identity над `VOID_PREKEY_SIG_V2`.
        #[serde(default, with = "serde_bytes")]
        sig: Vec<u8>,
        /// Пачка одноразовых ключей. Пустой список — старый клиент, печатать нечем.
        #[serde(default)]
        opks: Vec<void_envelope::offline_mail::OneTimePrekey>,
        /// ML-KEM-768 encapsulation key. Пусто — подпись v2.
        #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
        kem_ek: Vec<u8>,
    },
    /// Запросить prekey контакта у bootstrap.
    PrekeyGet {
        peer_id: String,
    },
    /// Ответ на PrekeyGet (или push после Put соседу через gossip — не используется).
    PrekeyOffer {
        peer_id: String,
        public_key: [u8; 32],
        #[serde(default)]
        not_after: u64,
        #[serde(default, with = "serde_bytes")]
        sig: Vec<u8>,
        /// Один одноразовый ключ. Нода уже вычеркнула его из своего набора.
        #[serde(default)]
        opk: Option<void_envelope::offline_mail::OneTimePrekey>,
        #[serde(default, skip_serializing_if = "Vec::is_empty", with = "serde_bytes")]
        kem_ek: Vec<u8>,
    },
    Encrypted {
        header: crypto::MessageHeader,
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
    },
    /// One onion cell: sealed to the next hop's onion X25519 key.
    Onion {
        eph: [u8; 32],
        nonce: [u8; 12],
        #[serde(with = "serde_bytes")]
        ct: Vec<u8>,
    },
    /// Exit hop → recipient. `src` is the logical sender (v1 only).
    OnionDrop {
        src: String,
        packet: Box<V1Packet>,
    },
    /// Фиксированная ячейка v2 (base64). Нода снимает один слот и пересылает.
    Onion2 {
        cell_b64: String,
    },
    /// Тело после exit. Отправителя нет: печать на identity получателя.
    OnionDeliver {
        body_b64: String,
    },
    /// Зарегистрировать очередь. PeerId получателя в кадре нет.
    CreateQueue {
        queue_id: [u8; 32],
        #[serde(with = "serde_bytes")]
        owner_pk: Vec<u8>,
        write_token: [u8; 32],
        expiry: u64,
        #[serde(with = "serde_bytes")]
        sig: Vec<u8>,
    },
    /// Положить один конверт в очередь. Снаружи только `queue_id` и бакет.
    QueueStore {
        queue_id: [u8; 32],
        proof: [u8; 32],
        #[serde(with = "serde_bytes")]
        blob: Vec<u8>,
    },
    QueueChallengeRequest {
        queue_id: [u8; 32],
    },
    QueueChallenge {
        nonce: [u8; 32],
        ts: u64,
    },
    QueueQuery {
        queue_id: [u8; 32],
        ts: u64,
        nonce: [u8; 32],
        #[serde(with = "serde_bytes")]
        sig: Vec<u8>,
    },
    QueueDeliver {
        blobs: Vec<Vec<u8>>,
    },
    /// Письмо или Commit группы. Один ciphertext на эпоху, без PeerId внутри MLS.
    GroupMls {
        group_id: String,
        epoch: u64,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    /// Публичный key package для вступления в MLS-группу.
    MlsKeyPackage {
        group_id: String,
        #[serde(with = "serde_bytes")]
        body: Vec<u8>,
    },
    Ack,
}

/// Письмо внутри печати v2. Hello/Ack несут PeerId отправителя; Encrypted — только заголовок сессии.
/// `Mailbox` — Store / Query / challenge: снаружи PeerId отправителя нет, ящик кладут по `recipient`.
pub enum V2Mail {
    Directed {
        from: PeerId,
        packet: V1Packet,
    },
    Encrypted {
        header: crypto::MessageHeader,
        ciphertext: Vec<u8>,
    },
    Mailbox {
        packet: V1Packet,
    },
}

/// Обратный путь внутри печати. На hop его нет: exit нужен, чтобы вернуть Ack / Challenge / Deliver.
#[derive(Clone)]
pub struct MailboxOnionRoute {
    pub token: [u8; 16],
    pub reply_to: Option<PeerId>,
    pub reply_hops: Vec<(PeerId, [u8; 32])>,
}

pub fn is_mailbox_onion_packet(packet: &V1Packet) -> bool {
    match packet {
        V1Packet::OfflineMailboxStore { envelopes, .. } => envelopes.len() <= 1,
        V1Packet::OfflineMailboxQuery { .. }
        | V1Packet::MailboxChallengeRequest { .. }
        | V1Packet::MailboxChallenge { .. }
        | V1Packet::OfflineMailboxDeliver { .. } => true,
        _ => false,
    }
}

fn mailbox_mail_packet(packet: &V1Packet) -> bool {
    is_mailbox_onion_packet(packet)
        || matches!(
            packet,
            V1Packet::Ack
                | V1Packet::CreateQueue { .. }
                | V1Packet::QueueStore { .. }
                | V1Packet::QueueChallengeRequest { .. }
                | V1Packet::QueueChallenge { .. }
                | V1Packet::QueueQuery { .. }
                | V1Packet::QueueDeliver { .. }
        )
}

fn push_peer(out: &mut Vec<u8>, peer: PeerId) -> bool {
    let id = peer.to_bytes();
    if id.is_empty() || id.len() > 255 {
        return false;
    }
    out.push(id.len() as u8);
    out.extend_from_slice(&id);
    true
}

/// `Ok(None)` — нулевая длина (нет адреса). `Err` — кадр обрезан или PeerId битый.
fn read_peer_at(buf: &[u8], i: &mut usize) -> Result<Option<PeerId>, ()> {
    let n = *buf.get(*i).ok_or(())? as usize;
    *i += 1;
    if n == 0 {
        return Ok(None);
    }
    let end = i.checked_add(n).ok_or(())?;
    let id = PeerId::from_bytes(buf.get(*i..end).ok_or(())?).map_err(|_| ())?;
    *i = end;
    Ok(Some(id))
}

/// Tag 4: `u32le` JSON кадра, token, адрес ответа и hop'ы обратно. Отправителя в кадре нет.
pub fn encode_v2_mailbox(
    packet: &V1Packet,
    token: &[u8; 16],
    reply_to: Option<PeerId>,
    reply_hops: &[(PeerId, [u8; 32])],
) -> Option<Vec<u8>> {
    encode_v2_mailbox_inner(packet, token, reply_to, reply_hops, false)
}

/// Tag 6: `u32le` CBOR кадра (без ×3.6 JSON-раздутия бинарного `ct`), token, адрес ответа и hop'ы обратно.
pub fn encode_v2_mailbox_cbor(
    packet: &V1Packet,
    token: &[u8; 16],
    reply_to: Option<PeerId>,
    reply_hops: &[(PeerId, [u8; 32])],
) -> Option<Vec<u8>> {
    encode_v2_mailbox_inner(packet, token, reply_to, reply_hops, true)
}

fn encode_v2_mailbox_inner(
    packet: &V1Packet,
    token: &[u8; 16],
    reply_to: Option<PeerId>,
    reply_hops: &[(PeerId, [u8; 32])],
    use_cbor: bool,
) -> Option<Vec<u8>> {
    if !mailbox_mail_packet(packet) || reply_hops.len() > 3 {
        return None;
    }
    let body = if use_cbor {
        cbor4ii::serde::to_vec(Vec::new(), packet).ok()?
    } else {
        serde_json::to_vec(packet).ok()?
    };
    if body.len() > u32::MAX as usize {
        return None;
    }
    let mut v = Vec::with_capacity(1 + 4 + body.len() + 16 + 64);
    v.push(if use_cbor { 6 } else { 4 });
    v.extend_from_slice(&(body.len() as u32).to_le_bytes());
    v.extend_from_slice(&body);
    v.extend_from_slice(token);
    match reply_to {
        Some(peer) => {
            if !push_peer(&mut v, peer) {
                return None;
            }
        }
        None => v.push(0),
    }
    v.push(reply_hops.len() as u8);
    for (peer, pk) in reply_hops {
        if !push_peer(&mut v, *peer) {
            return None;
        }
        v.extend_from_slice(pk);
    }
    Some(v)
}

pub fn decode_v2_mailbox(buf: &[u8]) -> Option<(V1Packet, MailboxOnionRoute)> {
    let (packet, route, _) = decode_v2_mailbox_with_cbor(buf)?;
    Some((packet, route))
}

/// Декодирует Tag 4 (JSON) или Tag 6 (CBOR). Третий элемент — `true` для CBOR.
pub fn decode_v2_mailbox_with_cbor(buf: &[u8]) -> Option<(V1Packet, MailboxOnionRoute, bool)> {
    let tag = *buf.first()?;
    let is_cbor = match tag {
        4 => false,
        6 => true,
        _ => return None,
    };
    let n = u32::from_le_bytes(buf.get(1..5)?.try_into().ok()?) as usize;
    let body_end = 5usize.checked_add(n)?;
    let raw = buf.get(5..body_end)?;
    let packet: V1Packet = if is_cbor {
        cbor4ii::serde::from_slice(raw).ok()?
    } else {
        serde_json::from_slice(raw).ok()?
    };
    if !mailbox_mail_packet(&packet) {
        return None;
    }
    let mut i = body_end;
    let token = buf.get(i..i + 16)?.try_into().ok()?;
    i += 16;
    let reply_to = read_peer_at(buf, &mut i).ok()?;
    let nh = *buf.get(i)? as usize;
    i += 1;
    if nh > 3 {
        return None;
    }
    let mut reply_hops = Vec::with_capacity(nh);
    for _ in 0..nh {
        let peer = read_peer_at(buf, &mut i).ok()?.filter(|id| !id.to_bytes().is_empty())?;
        let pk = buf.get(i..i + 32)?.try_into().ok()?;
        i += 32;
        reply_hops.push((peer, pk));
    }
    if i != buf.len() {
        return None;
    }
    Some((
        packet,
        MailboxOnionRoute {
            token,
            reply_to,
            reply_hops,
        },
        is_cbor,
    ))
}

fn encode_v2_mail(src: PeerId, packet: &V1Packet) -> Option<Vec<u8>> {
    match packet {
        V1Packet::Hello { .. } => {
            let id = src.to_bytes();
            if id.len() > 255 {
                return None;
            }
            let json = serde_json::to_vec(packet).ok()?;
            let mut v = Vec::with_capacity(2 + id.len() + json.len());
            v.push(1);
            v.push(id.len() as u8);
            v.extend_from_slice(&id);
            v.extend_from_slice(&json);
            Some(v)
        }
        V1Packet::Ack => {
            let id = src.to_bytes();
            if id.len() > 255 {
                return None;
            }
            let mut v = Vec::with_capacity(2 + id.len());
            v.push(3);
            v.push(id.len() as u8);
            v.extend_from_slice(&id);
            Some(v)
        }
        V1Packet::Encrypted { header, ciphertext } => {
            if !header.sealed.is_empty() {
                if header.sealed.len() > u16::MAX as usize {
                    return None;
                }
                let mut v = Vec::with_capacity(3 + header.sealed.len() + ciphertext.len());
                v.push(5);
                v.extend_from_slice(&(header.sealed.len() as u16).to_le_bytes());
                v.extend_from_slice(&header.sealed);
                v.extend_from_slice(ciphertext);
                return Some(v);
            }
            let mut v = Vec::with_capacity(41 + ciphertext.len());
            v.push(2);
            v.extend_from_slice(&header.dh_pub);
            v.extend_from_slice(&header.pn.to_le_bytes());
            v.extend_from_slice(&header.n.to_le_bytes());
            v.extend_from_slice(ciphertext);
            Some(v)
        }
        _ => None,
    }
}

pub fn decode_v2_mail(buf: &[u8]) -> Option<V2Mail> {
    let tag = *buf.first()?;
    match tag {
        1 | 3 => {
            let n = *buf.get(1)? as usize;
            if buf.len() < 2 + n {
                return None;
            }
            let from = PeerId::from_bytes(&buf[2..2 + n]).ok()?;
            if tag == 3 {
                if buf.len() != 2 + n {
                    return None;
                }
                return Some(V2Mail::Directed {
                    from,
                    packet: V1Packet::Ack,
                });
            }
            let packet: V1Packet = serde_json::from_slice(&buf[2 + n..]).ok()?;
            if !matches!(packet, V1Packet::Hello { .. }) {
                return None;
            }
            Some(V2Mail::Directed { from, packet })
        }
        2 => {
            if buf.len() < 41 {
                return None;
            }
            let mut dh_pub = [0u8; 32];
            dh_pub.copy_from_slice(&buf[1..33]);
            let pn = u32::from_le_bytes(buf[33..37].try_into().ok()?);
            let n = u32::from_le_bytes(buf[37..41].try_into().ok()?);
            Some(V2Mail::Encrypted {
                header: crypto::MessageHeader {
                    dh_pub,
                    pn,
                    n,
                    sealed: Vec::new(),
                },
                ciphertext: buf[41..].to_vec(),
            })
        }
        5 => {
            if buf.len() < 3 {
                return None;
            }
            let n = u16::from_le_bytes(buf[1..3].try_into().ok()?) as usize;
            if buf.len() < 3 + n {
                return None;
            }
            Some(V2Mail::Encrypted {
                header: crypto::MessageHeader {
                    dh_pub: [0u8; 32],
                    pn: 0,
                    n: 0,
                    sealed: buf[3..3 + n].to_vec(),
                },
                ciphertext: buf[3 + n..].to_vec(),
            })
        }
        4 | 6 => {
            let (packet, _) = decode_v2_mailbox(buf)?;
            Some(V2Mail::Mailbox { packet })
        }
        _ => None,
    }
}

/// Wrap `inner` for `dest` through live onion hops:
/// 1 node → 1 hop, 2 nodes → both, 3+ → three random (entry is connected).
pub fn wrap_onion_packet(
    hops: &[(PeerId, [u8; 32])],
    src: PeerId,
    dest: PeerId,
    inner: V1Packet,
    v2: bool,
) -> Option<V1Packet> {
    if hops.is_empty() || is_mailbox_onion_packet(&inner) {
        return None;
    }
    if v2 {
        if let Some(mail) = encode_v2_mail(src, &inner) {
            if let Ok(sealed) = seal_onion_deliver(dest, &mail) {
                if let Ok(cell) = void_onion::wrap_v2(&wire_hops(hops), wire_peer(dest), &sealed) {
                    return Some(V1Packet::Onion2 {
                        cell_b64: void_onion::b64_encode(&cell),
                    });
                }
            }
        }
    }
    let drop = V1Packet::OnionDrop {
        src: src.to_string(),
        packet: Box::new(inner),
    };
    let drop_val = serde_json::to_value(&drop).ok()?;
    let (eph, nonce, ct) = void_onion::wrap_layers(&wire_hops(hops), wire_peer(dest), drop_val).ok()?;
    Some(V1Packet::Onion { eph, nonce, ct })
}

fn seal_mailbox_cell(
    hops: &[(PeerId, [u8; 32])],
    dest: PeerId,
    mail: &[u8],
) -> Option<V1Packet> {
    if hops.is_empty() || hops[0].0 == dest {
        return None;
    }
    let sealed = seal_onion_deliver(dest, mail).ok()?;
    let cell = void_onion::wrap_v2(&wire_hops(hops), wire_peer(dest), &sealed).ok()?;
    Some(V1Packet::Onion2 {
        cell_b64: void_onion::b64_encode(&cell),
    })
}

/// Store / Query / challenge к bootstrap. Последний hop — сам ящик, entry — другой.
/// В v1 не падаем: `OnionDrop` положил бы PeerId отправителя в ячейку.
pub fn wrap_mailbox_onion(
    hops: &[(PeerId, [u8; 32])],
    dest: PeerId,
    inner: &V1Packet,
    token: [u8; 16],
    reply_to: PeerId,
) -> Option<V1Packet> {
    wrap_mailbox_onion_encoded(hops, dest, inner, token, reply_to, false)
}

/// То же, но в CBOR (Tag 6) — бинарный `ct` не раздувается в 3.6×.
pub fn wrap_mailbox_onion_cbor(
    hops: &[(PeerId, [u8; 32])],
    dest: PeerId,
    inner: &V1Packet,
    token: [u8; 16],
    reply_to: PeerId,
) -> Option<V1Packet> {
    wrap_mailbox_onion_encoded(hops, dest, inner, token, reply_to, true)
}

fn wrap_mailbox_onion_encoded(
    hops: &[(PeerId, [u8; 32])],
    dest: PeerId,
    inner: &V1Packet,
    token: [u8; 16],
    reply_to: PeerId,
    use_cbor: bool,
) -> Option<V1Packet> {
    if !is_mailbox_onion_packet(inner) || hops.len() < 2 {
        return None;
    }
    let forward: &[(PeerId, [u8; 32])] = if hops.last().is_some_and(|(peer, _)| *peer == dest) {
        &hops[..hops.len() - 1]
    } else {
        hops
    };
    if forward.is_empty() || forward[0].0 == dest {
        return None;
    }
    let reply_hops: Vec<(PeerId, [u8; 32])> = forward.iter().rev().cloned().collect();
    let mail = encode_v2_mailbox_inner(inner, &token, Some(reply_to), &reply_hops, use_cbor)?;
    seal_mailbox_cell(hops, dest, &mail)
}

/// Ответ ящика (Ack / Challenge / Deliver) по reply-path. Снова без отправителя.
pub fn wrap_mailbox_reply(
    hops: &[(PeerId, [u8; 32])],
    dest: PeerId,
    inner: &V1Packet,
    token: [u8; 16],
) -> Option<V1Packet> {
    let mail = encode_v2_mailbox(inner, &token, None, &[])?;
    seal_mailbox_cell(hops, dest, &mail)
}

/// Ответ ящика в CBOR (Tag 6): в одну 64 KiB ячейку влезает до 4 чанков вместо 1.
pub fn wrap_mailbox_reply_cbor(
    hops: &[(PeerId, [u8; 32])],
    dest: PeerId,
    inner: &V1Packet,
    token: [u8; 16],
) -> Option<V1Packet> {
    let mail = encode_v2_mailbox_cbor(inner, &token, None, &[])?;
    seal_mailbox_cell(hops, dest, &mail)
}

pub struct BuiltHello {
    pub packet: V1Packet,
    pub kem_dk: void_session::kem::KemDk,
}

pub fn build_v1_hello(
    transport: &libp2p_identity::Keypair,
    signer_peer: PeerId,
    recipient_peer: PeerId,
    x25519_static_pubkey: crypto::PublicKey,
    x25519_ephem_pubkey: crypto::PublicKey,
    kem_ct: &[u8],
) -> Option<BuiltHello> {
    let static_b = x25519_static_pubkey.to_bytes();
    let ephem_b = x25519_ephem_pubkey.to_bytes();
    let ts = void_session::hello::hello_now_secs();
    let mut nonce = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut nonce);
    let (kem_dk, kem_ek) = void_session::kem::generate();
    let transport_sig = sign_hello_transport_binding(
        transport,
        signer_peer,
        recipient_peer,
        &static_b,
        &ephem_b,
        ts,
        &nonce,
        HELLO_CAPS,
    )?;
    let pq_sig = sign_hello_pq(
        transport,
        signer_peer,
        recipient_peer,
        &static_b,
        &ephem_b,
        ts,
        &nonce,
        HELLO_CAPS,
        &kem_ek,
        kem_ct,
    )?;
    let transport_pubkey_pb = if void_peer_transport_public_key(signer_peer).is_some() {
        Vec::new()
    } else {
        transport.public().encode_protobuf()
    };
    Some(BuiltHello {
        packet: V1Packet::Hello {
            public_key: static_b,
            ephemeral_key: ephem_b,
            transport_sig,
            transport_pubkey_pb,
            caps: HELLO_CAPS,
            ts,
            nonce,
            kem_ek,
            kem_ct: kem_ct.to_vec(),
            pq_sig,
        },
        kem_dk,
    })
}


pub fn verify_onion_pk_sig(peer: PeerId, pk: &[u8; 32], sig: &[u8]) -> bool {
    let Some(pubk) = void_peer_transport_public_key(peer) else {
        return false;
    };
    pubk.verify(&void_onion::onion_pk_bind_message(wire_peer(peer), pk), sig)
}

pub fn onion_desc_fresh(epoch: u64, not_after: u64, now: u64) -> bool {
    epoch > 0 && not_after > now && not_after <= now.saturating_add(30 * 24 * 60 * 60)
}

pub fn verify_onion_desc(
    peer: PeerId,
    pk: &[u8; 32],
    epoch: u64,
    not_after: u64,
    operator: &str,
    sig: &[u8],
) -> bool {
    if operator.len() > 32 || operator.as_bytes().iter().any(|b| *b < 0x20 || *b == b';') {
        return false;
    }
    let Some(pubk) = void_peer_transport_public_key(peer) else {
        return false;
    };
    pubk.verify(
        &void_onion::desc_message(wire_peer(peer), pk, epoch, not_after, operator),
        sig,
    )
}

fn addr_is_quic_v1(ma: &Multiaddr) -> bool {
    use multiaddr::Protocol;
    ma.iter().any(|p| matches!(p, Protocol::Udp(_))) && ma.to_string().contains("quic-v1")
}

pub fn bootstrap_tcp_dial_addr(ma: &Multiaddr) -> Option<Multiaddr> {
    use multiaddr::Protocol;
    if addr_is_quic_v1(ma) {
        return None;
    }
    let mut out = Multiaddr::empty();
    let mut have_ip = false;
    let mut have_tcp = false;
    for p in ma.iter() {
        match p {
            Protocol::Ip4(_) | Protocol::Ip6(_) if !have_ip => {
                out.push(p);
                have_ip = true;
            }
            Protocol::Tcp(_) if !have_tcp => {
                out.push(p);
                have_tcp = true;
            }
            _ => {}
        }
    }
    if have_ip && have_tcp {
        Some(out)
    } else {
        None
    }
}

pub fn canonicalize_bootstrap_ma(ma: &Multiaddr) -> Option<Multiaddr> {
    use multiaddr::Protocol;
    let tcp = bootstrap_tcp_dial_addr(ma)?;
    let mut peer_before_circuit = None;
    let mut seen_circuit = false;
    let mut last_p2p = None;
    for p in ma.iter() {
        match p {
            Protocol::P2pCircuit => seen_circuit = true,
            Protocol::P2p(id) => {
                if !seen_circuit {
                    peer_before_circuit = Some(id);
                }
                last_p2p = Some(id);
            }
            _ => {}
        }
    }
    let pid = peer_before_circuit.or(last_p2p)?;
    let mut out = tcp;
    out.push(Protocol::P2p(pid));
    Some(out)
}

#[cfg(test)]
mod hello_freshness_tests {
    use super::*;
    use void_session::crypto::{PublicKey, StaticSecret};
    use libp2p_identity::Keypair;

    #[test]
    fn v2_signature_roundtrip() {
        let kp = Keypair::generate_ed25519();
        let signer = kp.public().to_peer_id();
        let recipient = Keypair::generate_ed25519().public().to_peer_id();
        let static_b =
            PublicKey::from(&StaticSecret::random_from_rng(rand::rngs::OsRng)).to_bytes();
        let ephem_b = PublicKey::from(&StaticSecret::random_from_rng(rand::rngs::OsRng)).to_bytes();
        let hello = build_v1_hello(
            &kp,
            signer,
            recipient,
            PublicKey::from(static_b),
            PublicKey::from(ephem_b),
            &[],
        )
        .unwrap();
        let V1Packet::Hello {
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
        } = hello.packet
        else {
            panic!("not hello");
        };
        assert!(ts != 0);
        assert!(nonce.iter().any(|b| *b != 0));
        assert_eq!(
            verify_hello_transport_binding(
                signer,
                recipient,
                &public_key,
                &ephemeral_key,
                &transport_sig,
                &transport_pubkey_pb,
                ts,
                &nonce,
                caps,
            ),
            Some(HelloBind::V3)
        );
        assert!(hello_pq_ok(
            signer,
            recipient,
            &public_key,
            &ephemeral_key,
            ts,
            &nonce,
            caps,
            &kem_ek,
            &kem_ct,
            &pq_sig,
            &transport_pubkey_pb,
        ));
        assert_eq!(kem_ek.len(), void_session::kem::EK_LEN);
        assert!(kem_ct.is_empty());
        assert!(verify_hello_transport_binding(
            signer,
            recipient,
            &public_key,
            &ephemeral_key,
            &transport_sig,
            &transport_pubkey_pb,
            ts.saturating_sub(HELLO_FRESHNESS_SECS + 1),
            &nonce,
            caps,
        )
        .is_none());
        assert!(verify_hello_transport_binding(
            signer,
            recipient,
            &public_key,
            &ephemeral_key,
            &transport_sig,
            &transport_pubkey_pb,
            ts,
            &nonce,
            caps ^ 1,
        )
        .is_none());
        assert!(hello_bind_ok(HelloBind::V3, caps, true));
        assert!(hello_bind_ok(HelloBind::V3, caps, false));
        assert!(!hello_bind_ok(HelloBind::V2, caps, true));
        assert!(!hello_bind_ok(HelloBind::V2, caps, false));
        assert!(!hello_bind_ok(HelloBind::V3, 0, true));
        assert!(!hello_bind_ok(HelloBind::V3, 0, false));
    }
}

#[cfg(test)]
mod mailbox_onion_mail_tests {
    use super::*;
    use libp2p_identity::Keypair;
    use void_envelope::offline_mail::OfflineEnvelope;

    fn envelope() -> OfflineEnvelope {
        OfflineEnvelope {
            v: 3,
            sender: String::new(),
            sender_pk: [0u8; 32],
            message_id: "m1".into(),
            kind: String::new(),
            eph: [1u8; 32],
            nonce: [2u8; 12],
            ct: b"hi".to_vec(),
            local_kind: String::new(),
        }
    }

    #[test]
    fn mailbox_mail_has_no_sender_field() {
        let alice = Keypair::generate_ed25519().public().to_peer_id();
        let bob = Keypair::generate_ed25519().public().to_peer_id();
        let entry = Keypair::generate_ed25519().public().to_peer_id();
        let packet = V1Packet::OfflineMailboxStore {
            recipient: bob.to_string(),
            envelopes: vec![envelope()],
        };
        let token = [7u8; 16];
        let mail = encode_v2_mailbox(&packet, &token, Some(alice), &[(entry, [9u8; 32])])
            .expect("mail");
        let (decoded, route) = decode_v2_mailbox(&mail).expect("decode");
        match decode_v2_mail(&mail) {
            Some(V2Mail::Mailbox { packet }) => {
                assert!(matches!(packet, V1Packet::OfflineMailboxStore { .. }));
            }
            _ => panic!("expected mailbox mail"),
        }
        let json = serde_json::to_vec(&decoded).expect("json");
        let alice_s = alice.to_string();
        assert!(
            !json.windows(alice_s.len()).any(|w| w == alice_s.as_bytes()),
            "sender peer id leaked into the mailbox packet"
        );
        assert_eq!(route.reply_to, Some(alice));
        assert_eq!(route.token, token);
        assert_eq!(route.reply_hops.len(), 1);
        assert!(wrap_onion_packet(&[(entry, [9u8; 32])], alice, bob, packet, true).is_none());
    }

    #[test]
    fn queue_reply_roundtrips_inside_the_mailbox_seal() {
        let dest = Keypair::generate_ed25519().public().to_peer_id();
        let hop = Keypair::generate_ed25519().public().to_peer_id();
        let token = [4u8; 16];
        let packet = V1Packet::QueueDeliver {
            blobs: vec![vec![1, 2, 3]],
        };
        let cell = wrap_mailbox_reply(&[(hop, [5u8; 32])], dest, &packet, token).expect("reply");
        assert!(matches!(cell, V1Packet::Onion2 { .. }));
        let mail = encode_v2_mailbox(&packet, &token, None, &[]).expect("mail");
        let (decoded, route) = decode_v2_mailbox(&mail).expect("decode");
        assert!(matches!(decoded, V1Packet::QueueDeliver { blobs } if blobs == vec![vec![1, 2, 3]]));
        assert!(route.reply_hops.is_empty());
        assert_eq!(route.token, token);
    }
}
