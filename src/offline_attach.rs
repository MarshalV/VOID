//! Куски офлайн-файла: чтение, резка, сборка. Голос использует тот же рез.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
<<<<<<< HEAD
use std::time::UNIX_EPOCH;
=======
<<<<<<< HEAD
=======
use std::time::UNIX_EPOCH;
>>>>>>> master
>>>>>>> onion_fix

use libp2p::PeerId;

use crate::file_transfer;
use crate::network::OfflineOutboxItem;
use crate::offline_mail::{
    assemble_voice_chunks, decode_voice_chunk_payload, split_capped_for_offline,
    OFFLINE_FILE_CHUNK_KIND, OFFLINE_FILE_MAX_BYTES, OFFLINE_VOICE_CHUNK_KIND,
    OFFLINE_VOICE_MAX_BYTES,
};
use crate::protocol::transfer_id_to_hex;

pub(crate) fn blake_hex(data: &[u8]) -> String {
    file_transfer::hash_file(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

<<<<<<< HEAD
=======
<<<<<<< HEAD
fn file_wire_cache() -> &'static Mutex<HashMap<(String, u64, u64), Vec<u8>>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, u64, u64), Vec<u8>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
=======
>>>>>>> onion_fix
fn offline_file_cache() -> std::sync::MutexGuard<'static, HashMap<(String, String, u64, u128), Vec<u8>>> {
    static CACHE: OnceLock<Mutex<HashMap<(String, String, u64, u128), Vec<u8>>>> = OnceLock::new();
    CACHE
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
<<<<<<< HEAD
=======
>>>>>>> master
>>>>>>> onion_fix
}

/// Байты, которые уйдут в конверт. Кэш `*.vfc` читается только с ключом.
/// `None` — файла нет или он больше офлайн-потолка.
pub(crate) fn load_offline_file(
    path: &str,
    filename: &str,
    cache_key: Option<&[u8; 32]>,
) -> Option<Vec<u8>> {
    let p = std::path::Path::new(path);
    let cache_id = std::fs::metadata(p).ok().map(|m| {
        let mtime = m
            .modified()
            .ok()
<<<<<<< HEAD
=======
<<<<<<< HEAD
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        (path.to_string(), m.len(), mtime)
    });
    if let Some(ref cid) = cache_id {
        if let Ok(g) = file_wire_cache().lock() {
            if let Some(hit) = g.get(cid) {
                return Some(hit.clone());
            }
=======
>>>>>>> onion_fix
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        (path.to_string(), filename.to_string(), m.len(), mtime)
    });
    if let Some(ref k) = cache_id {
        if let Some(hit) = offline_file_cache().get(k) {
            return Some(hit.clone());
<<<<<<< HEAD
=======
>>>>>>> master
>>>>>>> onion_fix
        }
    }
    let raw = if file_transfer::is_under_file_cache(p) {
        let key = cache_key?;
        file_transfer::read_cache_plain(p, key).ok()?
    } else {
        std::fs::read(p).ok()?
    };
    let kind = file_transfer::FileKind::from_filename(filename);
    let plain = crate::metadata_strip::strip_metadata_for_send(filename, kind, raw);
    // Исходник до 64 МиБ: после deflate он может уложиться в 8 МиБ очереди.
    if plain.is_empty() || plain.len() as u64 > 64 * 1024 * 1024 {
        return None;
    }
    let wire = crate::wire_compress::pack_file(&plain, filename);
    if wire.len() as u64 > OFFLINE_FILE_MAX_BYTES {
        None
    } else {
<<<<<<< HEAD
=======
<<<<<<< HEAD
        if let Some(cid) = cache_id {
            if let Ok(mut g) = file_wire_cache().lock() {
                if g.len() >= 16 {
                    g.clear();
                }
                g.insert(cid, wire.clone());
            }
=======
>>>>>>> onion_fix
        if let Some(k) = cache_id {
            let mut g = offline_file_cache();
            if g.len() >= 16 {
                g.clear();
            }
            g.insert(k, wire.clone());
<<<<<<< HEAD
=======
>>>>>>> master
>>>>>>> onion_fix
        }
        Some(wire)
    }
}

pub(crate) fn push_offline_chunks(
    items: &mut Vec<OfflineOutboxItem>,
    recipient: PeerId,
    transfer_id: &[u8; 16],
    bytes: &[u8],
    voice: bool,
) -> bool {
    let (max, kind, prefix) = if voice {
        (
            OFFLINE_VOICE_MAX_BYTES,
            OFFLINE_VOICE_CHUNK_KIND,
            "vchunk",
        )
    } else {
        (OFFLINE_FILE_MAX_BYTES, OFFLINE_FILE_CHUNK_KIND, "fchunk")
    };
    let Some(chunks) = split_capped_for_offline(transfer_id, bytes, max) else {
        return false;
    };
    let tid_hex = transfer_id_to_hex(transfer_id);
    for (i, payload) in chunks.into_iter().enumerate() {
        items.push(OfflineOutboxItem {
            recipient,
            message_id: format!("{prefix}:{tid_hex}:{i}"),
            kind: kind.to_string(),
            payload,
        });
    }
    true
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub(crate) struct ChunkBin {
    pub total: u32,
    pub total_size: u32,
    pub chunks: HashMap<u32, Vec<u8>>,
}

/// `Some(None)` — кусок принят, файл ещё не собран.
/// `Some(Some((transfer_hex, bytes)))` — собран и снят с полки.
/// `None` — битый кусок или конфликт метаданных.
pub(crate) fn absorb_chunk(
    bins: &mut HashMap<String, ChunkBin>,
    plaintext: &[u8],
) -> Option<Option<(String, Vec<u8>)>> {
    let chunk = decode_voice_chunk_payload(plaintext)?;
    let tid = transfer_id_to_hex(&chunk.transfer_id);
    let entry = bins.entry(tid.clone()).or_insert_with(|| ChunkBin {
        total: chunk.total,
        total_size: chunk.total_size,
        chunks: HashMap::new(),
    });
    if entry.total != chunk.total || entry.total_size != chunk.total_size {
        return None;
    }
    entry.chunks.insert(chunk.index, chunk.data);
    if entry.chunks.len() < entry.total as usize {
        return Some(None);
    }
    let done = assemble_voice_chunks(entry.total, entry.total_size, &entry.chunks)?;
    bins.remove(&tid);
    Some(Some((tid, done)))
}
