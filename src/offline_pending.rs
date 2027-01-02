//! Зашифрованное хранилище незавершённых офлайн-вложений (`offline_pending.bin`).
//!
//! Нода удаляет отданные конверты из ящика сразу при `OfflineMailboxDeliver`.
//! Если клиент закроется посреди скачивания многочанкового аудио/файла, без этого
//! буфера все уже принятые чанки пропадут из RAM навсегда.

use std::collections::HashMap;
use std::error::Error;
use std::path::Path;

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};

use crate::offline_attach::ChunkBin;
use crate::paths;
use crate::protocol::ChatMessage;

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct OfflinePendingState {
    pub pending_offline_env_ids: HashMap<String, Vec<String>>,
    pub pending_offline_voice: HashMap<String, ChunkBin>,
    pub pending_offline_files: HashMap<String, ChunkBin>,
    pub pending_incoming_voice: Vec<ChatMessage>,
    pub pending_incoming_files: Vec<ChatMessage>,
    pub held_offline_voice: HashMap<String, Vec<u8>>,
    pub held_offline_files: HashMap<String, Vec<u8>>,
}

impl OfflinePendingState {
    pub(crate) fn is_empty(&self) -> bool {
        self.pending_offline_env_ids.is_empty()
            && self.pending_offline_voice.is_empty()
            && self.pending_offline_files.is_empty()
            && self.pending_incoming_voice.is_empty()
            && self.pending_incoming_files.is_empty()
            && self.held_offline_voice.is_empty()
            && self.held_offline_files.is_empty()
    }
}

pub(crate) struct OfflinePendingStore;

impl OfflinePendingStore {
    pub(crate) const FILE: &'static str = "offline_pending.bin";
    const FILE_TMP: &'static str = "offline_pending.bin.tmp";
    const FILE_BAK: &'static str = "offline_pending.bin.bak";
    /// Потолок незавершённого буфера на диске (до нескольких файлов по 8 МиБ).
    const PLAINTEXT_MAX: usize = 64 * 1024 * 1024;

    pub(crate) fn load(master_key: &[u8; 32]) -> Result<OfflinePendingState, Box<dyn Error>> {
        Self::load_from(master_key, &paths::data_file(Self::FILE))
    }

    pub(crate) fn save(
        master_key: &[u8; 32],
        state: &OfflinePendingState,
    ) -> Result<(), Box<dyn Error>> {
        Self::save_to(
            master_key,
            state,
            &paths::data_file(Self::FILE),
            &paths::data_file(Self::FILE_TMP),
            &paths::data_file(Self::FILE_BAK),
        )
    }

    fn load_from(
        master_key: &[u8; 32],
        path: &Path,
    ) -> Result<OfflinePendingState, Box<dyn Error>> {
        if !path.exists() {
            return Ok(OfflinePendingState::default());
        }
        let data = std::fs::read(path)?;
        if data.len() < 12 {
            return Err("invalid offline_pending".into());
        }
        let (nonce_bytes, ciphertext) = data.split_at(12);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ciphertext)
            .map_err(|e| format!("offline_pending decrypt: {e}"))?;
        if plaintext.len() > Self::PLAINTEXT_MAX {
            return Err("offline_pending too large".into());
        }
        let state: OfflinePendingState = bincode::deserialize(&plaintext)?;
        Ok(state)
    }

    fn save_to(
        master_key: &[u8; 32],
        state: &OfflinePendingState,
        path: &Path,
        path_tmp: &Path,
        path_bak: &Path,
    ) -> Result<(), Box<dyn Error>> {
        if state.is_empty() {
            let _ = std::fs::remove_file(path);
            let _ = std::fs::remove_file(path_tmp);
            let _ = std::fs::remove_file(path_bak);
            return Ok(());
        }
        let plaintext = bincode::serialize(state)?;
        if plaintext.len() > Self::PLAINTEXT_MAX {
            return Err("offline_pending exceeds limit".into());
        }
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key));
        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_ref())
            .map_err(|e| format!("offline_pending encrypt: {e}"))?;
        let mut out = Vec::with_capacity(12 + ciphertext.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ciphertext);
        std::fs::write(path_tmp, &out)?;
        if path.exists() {
            let _ = std::fs::remove_file(path_bak);
            let _ = std::fs::rename(path, path_bak);
        }
        std::fs::rename(path_tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_preserves_partial_chunks_and_clears_when_empty() {
        let dir = std::env::temp_dir().join(format!(
            "void-offline-pending-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("offline_pending.bin");
        let tmp = dir.join("offline_pending.bin.tmp");
        let bak = dir.join("offline_pending.bin.bak");
        let key = [0x42u8; 32];

        let mut chunks = HashMap::new();
        chunks.insert(0, vec![1, 2, 3, 4]);
        chunks.insert(1, vec![5, 6, 7, 8]);
        let mut state = OfflinePendingState::default();
        state.pending_offline_voice.insert(
            "aabb".into(),
            ChunkBin {
                total: 5,
                total_size: 20,
                chunks,
            },
        );
        state
            .pending_offline_env_ids
            .insert("aabb".into(), vec!["e1".into(), "e2".into()]);

        OfflinePendingStore::save_to(&key, &state, &file, &tmp, &bak).unwrap();
        assert!(file.exists());

        let loaded = OfflinePendingStore::load_from(&key, &file).unwrap();
        let bin = loaded.pending_offline_voice.get("aabb").unwrap();
        assert_eq!(bin.total, 5);
        assert_eq!(bin.chunks.len(), 2);
        assert_eq!(bin.chunks.get(&1).unwrap(), &vec![5, 6, 7, 8]);
        assert_eq!(loaded.pending_offline_env_ids["aabb"].len(), 2);

        OfflinePendingStore::save_to(&key, &OfflinePendingState::default(), &file, &tmp, &bak)
            .unwrap();
        assert!(!file.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
