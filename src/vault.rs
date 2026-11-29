//! Зашифрованный vault (`vault.bin`) и обёртка мастер-ключа (`void.key`).

use std::error::Error;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use blake2::{Blake2b512, Digest};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::crypto;
use crate::group::GroupChat;
use crate::paths;

#[derive(Serialize, Deserialize, Clone, Default)]
pub(crate) struct AddressBookEntry {
    pub(crate) peer_id: String,
    pub(crate) display_name: String,
    /// Последние известные multiaddr собеседника — прогреваем kbuckets Kademlia
    /// на старте, чтобы «написать контакту» работало без предварительного
    /// дозвона. Старые vault'ы без этого поля читаются нормально.
    #[serde(default)]
    pub(crate) addrs: Vec<String>,
    /// X25519 static public key для офлайн-почты через DHT.
    #[serde(default)]
    pub(crate) x25519_public: Option<[u8; 32]>,
    /// Очередь этого контакта: наш owner-секрет и его write-грант.
    #[serde(default)]
    pub(crate) queue: Option<crate::queue_mail::ContactQueueRecord>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct StorageData {
    #[serde(default = "storage_format_v2")]
    format_version: u32,
    pub(crate) nickname: String,
    pub(crate) keypair_bytes: Vec<u8>,
    pub(crate) static_secret_bytes: [u8; 32],
    #[serde(default)]
    pub(crate) address_book: Vec<AddressBookEntry>,
    /// Известные VOID bootstrap-ноды (полные multiaddr с `/p2p/`). Обмениваются с участниками сети.
    #[serde(default)]
    pub(crate) void_bootstraps: Vec<String>,
    /// Групповые чаты (format_version >= 2).
    #[serde(default)]
    pub(crate) groups: Vec<GroupChat>,
    /// Группы, из которых пользователь вышел (не показывать и не принимать сообщения).
    #[serde(default)]
        pub(crate) left_groups: Vec<String>,
    /// IDs офлайн-почты, которые уже обработаны (сохраняются при выходе и загружаются при входе).
    #[serde(default)]
    pub(crate) processed_offline_mail_ids: Vec<String>,
    /// Состояние MLS-групп. Лежит в том же vault, под тем же мастер-ключом.
    #[serde(default)]
    pub(crate) mls_snapshot: Option<crate::group_mls::MlsSnapshot>,
}

fn storage_format_v2() -> u32 {
    2
}

pub(crate) struct Storage;
impl Storage {
    /// Максимум байт JSON после расшифровки `vault.bin` (защита от чрезмерного `serde_json`).
    const VAULT_PLAINTEXT_JSON_MAX: usize = 2 * 1024 * 1024;
    const VAULT_NICKNAME_MAX: usize = 256;
    const VAULT_KEYPAIR_BYTES_MAX: usize = 16384;
    const VAULT_ADDRESS_BOOK_MAX_ENTRIES: usize = 4096;
    const VAULT_ENTRY_PEER_ID_MAX: usize = 256;
    const VAULT_ENTRY_NAME_MAX: usize = 256;
    const VAULT_ENTRY_ADDRS_MAX: usize = 128;
    const VAULT_ENTRY_ONE_ADDR_MAX: usize = 1024;
    const VAULT_BOOTSTRAPS_MAX: usize = 64;
    const VAULT_BOOTSTRAP_ONE_ADDR_MAX: usize = 1024;
        const VAULT_GROUPS_MAX: usize = 512;
    const VAULT_PROCESSED_OFFLINE_MAIL_MAX: usize = 65536;
    const VAULT_LEFT_GROUPS_MAX: usize = 512;

    pub(crate) const FILE: &'static str = "vault.bin";
    const FILE_TMP: &'static str = "vault.bin.tmp";
    const FILE_BAK: &'static str = "vault.bin.bak";
    pub(crate) const KEY_FILE: &'static str = "void.key";
    /// Магия обёртки `void.key` v2: Argon2id 32 МиБ, AES-GCM без AAD (чтение старых файлов).
    const KEY_WRAP_MAGIC_V2: &'static [u8; 8] = b"VOIDKEY2";
    /// v3: Argon2id 64 МиБ, AES-GCM с AAD `VOIDKEY3`.
    const KEY_WRAP_MAGIC: &'static [u8; 8] = b"VOIDKEY3";
    const KEY_WRAP_AAD: &'static [u8] = b"VOIDKEY3";
    const WRAP_SALT_LEN: usize = 32;
    const WRAP_NONCE_LEN: usize = 12;
    const WRAP_M_COST_KIB_V3: u32 = 65536;
    const WRAP_M_COST_KIB_V2: u32 = 32768;
    const VAULT_AAD: &'static [u8] = b"VOID_VAULT.bin\0v2";

    fn derive_wrap_key(
        password: &[u8],
        salt: &[u8],
        m_cost_kib: u32,
    ) -> Result<[u8; 32], Box<dyn Error>> {
        let params = Params::new(m_cost_kib, 3, 4, Some(32)).map_err(|e| e.to_string())?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut key = [0u8; 32];
        argon
            .hash_password_into(password, salt, &mut key)
            .map_err(|e| format!("argon2: {}", e))?;
        Ok(key)
    }

    /// Пишет `void.key`: мастер-ключ vault (32 байта) зашифрован паролем (KDF Argon2id + AES-GCM).
    pub(crate) fn write_wrapped_master_key_file(
        master_plain: &[u8; 32],
        password: &str,
    ) -> Result<(), Box<dyn Error>> {
        let mut salt = vec![0u8; Self::WRAP_SALT_LEN];
        rand::thread_rng().fill_bytes(&mut salt);
        let wrap_key = Self::derive_wrap_key(password.as_bytes(), &salt, Self::WRAP_M_COST_KIB_V3)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&wrap_key));
        let mut nonce = [0u8; Self::WRAP_NONCE_LEN];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: master_plain.as_ref(),
                    aad: Self::KEY_WRAP_AAD,
                },
            )
            .map_err(|e| format!("wrap key encrypt: {}", e))?;
        let mut blob = Vec::with_capacity(8 + salt.len() + nonce.len() + ct.len());
        blob.extend_from_slice(Self::KEY_WRAP_MAGIC);
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ct);
        std::fs::write(paths::data_file(Self::KEY_FILE), &blob)?;
        Ok(())
    }

    /// Считывает мастер-ключ из `void.key` v2 (Argon2id + AES-GCM).
    pub(crate) fn unwrap_master_key_file(password: &str) -> Result<[u8; 32], Box<dyn Error>> {
        let blob = std::fs::read(paths::data_file(Self::KEY_FILE))?;
        Self::unwrap_master_key_bytes(&blob, password)
    }

    fn unwrap_master_key_bytes(blob: &[u8], password: &str) -> Result<[u8; 32], Box<dyn Error>> {
        let min =
            Self::KEY_WRAP_MAGIC.len() + Self::WRAP_SALT_LEN + Self::WRAP_NONCE_LEN + 16;
        if blob.len() < min {
            return Err("void.key слишком короткий или повреждён".into());
        }
        let (magic, rest) = blob.split_at(Self::KEY_WRAP_MAGIC.len());
        let (m_cost, aad): (u32, &[u8]) = if magic == Self::KEY_WRAP_MAGIC.as_slice() {
            (Self::WRAP_M_COST_KIB_V3, Self::KEY_WRAP_AAD)
        } else if magic == Self::KEY_WRAP_MAGIC_V2.as_slice() {
            (Self::WRAP_M_COST_KIB_V2, b"")
        } else {
            return Err(
                "void.key без магии VOIDKEY3/VOIDKEY2 (ожидается формат с паролём)".into(),
            );
        };
        let (salt, rest) = rest.split_at(Self::WRAP_SALT_LEN);
        let (nonce, ct) = rest.split_at(Self::WRAP_NONCE_LEN);
        let wrap_key = Self::derive_wrap_key(password.as_bytes(), salt, m_cost)?;
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&wrap_key));
        let nonce_g = Nonce::from_slice(nonce);
        let plain = if aad.is_empty() {
            cipher.decrypt(nonce_g, ct.as_ref())
        } else {
            cipher.decrypt(nonce_g, Payload { msg: ct, aad })
        }
        .map_err(|_| "Неверный пароль или повреждённый void.key".to_string())?;
        if plain.len() != 32 {
            return Err("void.key: некорректная длина мастер-ключа".into());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&plain);
        Ok(out)
    }

    pub(crate) fn read_key_blob() -> Result<Vec<u8>, std::io::Error> {
        std::fs::read(paths::data_file(Self::KEY_FILE))
    }

    pub(crate) fn is_wrapped_keyfile(raw: &[u8]) -> bool {
        raw.len() >= Self::KEY_WRAP_MAGIC.len()
            && (&raw[..Self::KEY_WRAP_MAGIC.len()] == Self::KEY_WRAP_MAGIC.as_slice()
                || &raw[..Self::KEY_WRAP_MAGIC.len()] == Self::KEY_WRAP_MAGIC_V2.as_slice())
    }

        pub(crate) fn save(
        master_key: &[u8; 32],
        nickname: &str,
        keypair: Option<&libp2p::identity::Keypair>,
        static_secret: Option<&crypto::StaticSecret>,
        address_book: Option<&[AddressBookEntry]>,
        void_bootstraps: Option<&[String]>,
        groups: Option<&[GroupChat]>,
        left_groups: Option<&[String]>,
        processed_offline_mail_ids: Option<&[String]>,
        mls_snapshot: Option<&crate::group_mls::MlsSnapshot>,
    ) -> Result<(), Box<dyn Error>> {
        let current_load = Self::load(master_key);

        let keypair_bytes = if let Some(kp) = keypair {
            kp.to_protobuf_encoding()?
        } else if let Ok(ref c) = current_load {
            if c.keypair_bytes.is_empty() {
                return Err("vault: keypair в файле пустой — запись отменена".into());
            }
            c.keypair_bytes.clone()
        } else {
            return Err(format!(
                "vault: не удалось прочитать {} перед сохранением ({}). Запись отменена, чтобы не затереть ключи.",
                Self::FILE,
                current_load.err().map(|e| e.to_string()).unwrap_or_default()
            )
            .into());
        };

        let static_secret_bytes = if let Some(ss) = static_secret {
            ss.to_bytes()
        } else if let Ok(ref c) = current_load {
            c.static_secret_bytes
        } else {
            return Err("vault: нет static_secret для сохранения".into());
        };

        let address_book_vec: Vec<AddressBookEntry> = if let Some(ab) = address_book {
            ab.to_vec()
        } else {
            current_load
                .as_ref()
                .map(|c| c.address_book.clone())
                .unwrap_or_default()
        };

        let void_bootstraps_vec: Vec<String> = if let Some(bs) = void_bootstraps {
            bs.to_vec()
        } else {
            current_load
                .as_ref()
                .map(|c| c.void_bootstraps.clone())
                .unwrap_or_default()
        };

        let groups_vec: Vec<GroupChat> = if let Some(gs) = groups {
            gs.to_vec()
        } else {
            current_load
                .as_ref()
                .map(|c| c.groups.clone())
                .unwrap_or_default()
        };

        let left_groups_vec: Vec<String> = if let Some(lg) = left_groups {
            lg.to_vec()
        } else {
            current_load
                .as_ref()
                .map(|c| c.left_groups.clone())
                .unwrap_or_default()
        };
                let processed_offline_mail_ids_vec: Vec<String> = if let Some(ids) = processed_offline_mail_ids {
            ids.to_vec()
        } else {
            current_load
                .as_ref()
                .map(|c| c.processed_offline_mail_ids.clone())
                .unwrap_or_default()
        };
        let mls_snapshot = match mls_snapshot {
            Some(snap) => Some(snap.clone()),
            None => current_load
                .as_ref()
                .ok()
                .and_then(|c| c.mls_snapshot.clone()),
        };

                let data = StorageData {
            format_version: 2,
            nickname: nickname.to_string(),
            keypair_bytes,
            static_secret_bytes,
            address_book: address_book_vec,
            void_bootstraps: void_bootstraps_vec,
            groups: groups_vec,
            left_groups: left_groups_vec,
            processed_offline_mail_ids: processed_offline_mail_ids_vec,
            mls_snapshot,
        };
        let plaintext = serde_json::to_vec(&data)?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key.as_slice()));

        let mut nonce_bytes = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext.as_ref(),
                    aad: Self::VAULT_AAD,
                },
            )
            .map_err(|e| format!("Encryption error: {}", e))?;

        let mut final_data = nonce_bytes.to_vec();
        final_data.extend(ciphertext);

        // Сначала пишем во временный файл, затем подменяем vault — иначе при сбое
        // посередине fs::write остаётся усечённый vault и следующий load() ломается,
        // после чего старый save подставлял пустой keypair и окончательно портил ключи.
        let path = paths::data_file(Self::FILE);
        let path_tmp = paths::data_file(Self::FILE_TMP);
        let path_bak = paths::data_file(Self::FILE_BAK);
        std::fs::write(&path_tmp, &final_data)?;
        if path.exists() {
            let _ = std::fs::remove_file(&path_bak);
            std::fs::rename(&path, &path_bak)?;
        }
        std::fs::rename(&path_tmp, &path)?;
        let _ = std::fs::remove_file(&path_bak);
        Ok(())
    }

    fn validate_plain_storage(s: &StorageData) -> Result<(), Box<dyn Error>> {
        if s.nickname.len() > Self::VAULT_NICKNAME_MAX {
            return Err(format!(
                "vault: nickname длиннее {} байт",
                Self::VAULT_NICKNAME_MAX
            )
            .into());
        }
        if s.keypair_bytes.len() > Self::VAULT_KEYPAIR_BYTES_MAX {
            return Err(format!(
                "vault: keypair_bytes больше {} байт",
                Self::VAULT_KEYPAIR_BYTES_MAX
            )
            .into());
        }
        if s.address_book.len() > Self::VAULT_ADDRESS_BOOK_MAX_ENTRIES {
            return Err(format!(
                "vault: address_book больше {} записей",
                Self::VAULT_ADDRESS_BOOK_MAX_ENTRIES
            )
            .into());
        }
        for (i, e) in s.address_book.iter().enumerate() {
            if e.peer_id.len() > Self::VAULT_ENTRY_PEER_ID_MAX {
                return Err(format!(
                    "vault: address_book[{}].peer_id слишком длинный",
                    i
                )
                .into());
            }
            if e.display_name.len() > Self::VAULT_ENTRY_NAME_MAX {
                return Err(format!(
                    "vault: address_book[{}].display_name слишком длинный",
                    i
                )
                .into());
            }
            if e.addrs.len() > Self::VAULT_ENTRY_ADDRS_MAX {
                return Err(format!(
                    "vault: address_book[{}].addrs — слишком много адресов",
                    i
                )
                .into());
            }
            for (j, a) in e.addrs.iter().enumerate() {
                if a.len() > Self::VAULT_ENTRY_ONE_ADDR_MAX {
                    return Err(format!(
                        "vault: address_book[{}].addrs[{}] — строка multiaddr слишком длинная",
                        i, j
                    )
                    .into());
                }
            }
            if let Some(q) = &e.queue {
                if q.owner_secret.len() > 512 || q.prev_owner_secret.len() > 512 {
                    return Err(format!("vault: address_book[{}].queue — секрет длиннее 512 байт", i).into());
                }
            }
        }
        if s.void_bootstraps.len() > Self::VAULT_BOOTSTRAPS_MAX {
            return Err(format!(
                "vault: void_bootstraps больше {} записей",
                Self::VAULT_BOOTSTRAPS_MAX
            )
            .into());
        }
        for (i, a) in s.void_bootstraps.iter().enumerate() {
            if a.len() > Self::VAULT_BOOTSTRAP_ONE_ADDR_MAX {
                return Err(format!(
                    "vault: void_bootstraps[{}] — строка multiaddr слишком длинная",
                    i
                )
                .into());
            }
        }
        if s.groups.len() > Self::VAULT_GROUPS_MAX {
            return Err(format!(
                "vault: groups больше {} записей",
                Self::VAULT_GROUPS_MAX
            )
            .into());
        }
        for (i, g) in s.groups.iter().enumerate() {
            if !crate::group::validate_group_chat(g) {
                return Err(format!("vault: groups[{}] — некорректные данные", i).into());
            }
        }
                if s.processed_offline_mail_ids.len() > Self::VAULT_PROCESSED_OFFLINE_MAIL_MAX {
            return Err(format!(
                "vault: processed_offline_mail_ids больше {} записей",
                Self::VAULT_PROCESSED_OFFLINE_MAIL_MAX
            )
            .into());
        }
        if s.left_groups.len() > Self::VAULT_LEFT_GROUPS_MAX {
            return Err(format!(
                "vault: left_groups больше {} записей",
                Self::VAULT_LEFT_GROUPS_MAX
            )
            .into());
        }
        for (i, gid) in s.left_groups.iter().enumerate() {
            if !crate::group::validate_group_id(gid) {
                return Err(format!("vault: left_groups[{}] — некорректный id", i).into());
            }
        }
        Ok(())
    }

    pub(crate) fn load(master_key: &[u8; 32]) -> Result<StorageData, Box<dyn Error>> {
        let path = paths::data_file(Self::FILE);
        if !path.exists() {
            return Err("Vault file not found".into());
        }
        let data = std::fs::read(&path)?;
        if data.len() < 12 {
            return Err("Invalid vault".into());
        }

        let (nonce_bytes, ciphertext) = data.split_at(12);
        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(master_key.as_slice()));
        let nonce = Nonce::from_slice(nonce_bytes);

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext,
                    aad: Self::VAULT_AAD,
                },
            )
            .or_else(|_| cipher.decrypt(nonce, ciphertext))
            .map_err(|e| format!("Decryption error: {}", e))?;

        if plaintext.len() > Self::VAULT_PLAINTEXT_JSON_MAX {
            return Err(format!(
                "vault: размер plaintext {} превышает лимит {} байт",
                plaintext.len(),
                Self::VAULT_PLAINTEXT_JSON_MAX
            )
            .into());
        }

        let storage: StorageData = serde_json::from_slice(&plaintext)?;
        Self::validate_plain_storage(&storage)?;
        if storage.format_version != 1 && storage.format_version != 2 {
            return Err(format!(
                "vault: неподдерживаемая format_version {}",
                storage.format_version
            )
            .into());
        }
        Ok(storage)
    }
}

/// Какой экран разблокировки vault показать при старте.
#[derive(Clone)]
pub(crate) enum VaultUnlockKind {
    /// Нет `vault.bin`: создаём профиль, пароль задаётся дважды.
    CreateProfile,
    /// Обычный вход: `void.key` в формате Argon2id + AES-GCM.
    OpenWrappedKey,
    /// Старый `void.key` ровно 32 байта сырого мастер-ключа — перенос на защищённый формат.
    MigratePlainMaster(Zeroizing<[u8; 32]>),
}

#[cfg(feature = "egui-ui")]
pub(crate) struct VaultUnlockState {
    pub kind: VaultUnlockKind,
    pub password: String,
    pub password_confirm: String,
    pub error: Option<String>,
    /// Сохранить пароль (Windows: Credential Manager + void.pwd; macOS/Linux: void.pwd).
    pub remember_password: bool,
    /// Автоматически разблокировать при старте (пароль подставлен из хранилища).
    pub try_auto_unlock: bool,
}

#[cfg(feature = "egui-ui")]
impl VaultUnlockState {
    pub(crate) fn new(kind: VaultUnlockKind) -> Self {
        Self {
            kind,
            password: String::new(),
            password_confirm: String::new(),
            error: None,
            remember_password: true,
            try_auto_unlock: false,
        }
    }
}

#[cfg(windows)]
const KEYRING_SERVICE: &str = "void-p2p-messenger";
#[cfg(windows)]
const KEYRING_USER: &str = "vault";
const SESSION_PWD_FILE: &str = "void.pwd";
const SESSION_PWD_MAGIC: &[u8; 8] = b"VOIDPWD1";

#[cfg(windows)]
fn session_file_save_dpapi(password: &str) -> Result<(), Box<dyn Error>> {
    use windows_dpapi::{encrypt_data, Scope};
    let encrypted = encrypt_data(password.as_bytes(), Scope::User)
        .map_err(|e| format!("dpapi encrypt: {e}"))?;
    std::fs::write(paths::data_file(SESSION_PWD_FILE), encrypted)?;
    Ok(())
}

#[cfg(windows)]
fn session_file_load_dpapi() -> Option<String> {
    use windows_dpapi::{decrypt_data, Scope};
    let data = std::fs::read(paths::data_file(SESSION_PWD_FILE)).ok()?;
    if data.starts_with(SESSION_PWD_MAGIC) {
        return None;
    }
    let plain = decrypt_data(&data, Scope::User).ok()?;
    String::from_utf8(plain).ok().filter(|s| !s.is_empty())
}

fn session_file_key() -> [u8; 32] {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let mut hasher = Blake2b512::new();
    // v2: do not bind to current_exe() — path changes would invalidate void.pwd.
    hasher.update(b"void-session-v2");
    hasher.update(user.as_bytes());
    if let Some(home) = dirs::home_dir() {
        hasher.update(home.to_string_lossy().as_bytes());
    }
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&hash[..32]);
    key
}

/// Legacy key (exe path) — try once so old void.pwd still unlocks after upgrade.
fn session_file_key_v1() -> [u8; 32] {
    let user = std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_default();
    let mut hasher = Blake2b512::new();
    hasher.update(b"void-session-v1");
    hasher.update(user.as_bytes());
    if let Ok(exe) = std::env::current_exe() {
        hasher.update(exe.to_string_lossy().as_bytes());
    }
    let hash = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&hash[..32]);
    key
}

fn session_file_save_aes(password: &str) -> Result<(), Box<dyn Error>> {
    let key = session_file_key();
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key));
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce), password.as_bytes())
        .map_err(|e| format!("session encrypt: {e}"))?;
    let mut blob = Vec::with_capacity(SESSION_PWD_MAGIC.len() + nonce.len() + ct.len());
    blob.extend_from_slice(SESSION_PWD_MAGIC);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);
    std::fs::write(paths::data_file(SESSION_PWD_FILE), &blob)?;
    Ok(())
}

fn session_file_decrypt_aes(data: &[u8], key: &[u8; 32]) -> Option<String> {
    if data.len() < SESSION_PWD_MAGIC.len() + 12 + 16 {
        return None;
    }
    if &data[..SESSION_PWD_MAGIC.len()] != SESSION_PWD_MAGIC {
        return None;
    }
    let rest = &data[SESSION_PWD_MAGIC.len()..];
    let (nonce, ct) = rest.split_at(12);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key));
    let plain = cipher
        .decrypt(Nonce::from_slice(nonce), ct.as_ref())
        .ok()?;
    String::from_utf8(plain).ok().filter(|s| !s.is_empty())
}

fn session_file_load_aes() -> Option<String> {
    let data = std::fs::read(paths::data_file(SESSION_PWD_FILE)).ok()?;
    if let Some(pwd) = session_file_decrypt_aes(&data, &session_file_key()) {
        return Some(pwd);
    }
    // Upgrade path: decrypt with v1 key, rewrite under v2.
    let pwd = session_file_decrypt_aes(&data, &session_file_key_v1())?;
    let _ = session_file_save_aes(&pwd);
    Some(pwd)
}

fn session_file_save(password: &str) -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    {
        if session_file_save_dpapi(password).is_ok() {
            return Ok(());
        }
    }
    session_file_save_aes(password)
}

fn session_file_load() -> Option<String> {
    #[cfg(windows)]
    {
        if let Some(pwd) = session_file_load_dpapi() {
            return Some(pwd);
        }
    }
    session_file_load_aes()
}

fn session_file_clear() {
    let _ = std::fs::remove_file(paths::data_file(SESSION_PWD_FILE));
}

#[cfg(windows)]
fn keyring_entry() -> Result<keyring::Entry, Box<dyn Error>> {
    keyring::Entry::new(KEYRING_SERVICE, KEYRING_USER).map_err(|e| e.into())
}

/// Сохраняет пароль vault.
/// Windows: Credential Manager + void.pwd. macOS/Linux: только void.pwd
/// (Keychain на Mac всплывает при каждом старте без Developer ID).
pub(crate) fn save_remembered_password(password: &str) -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    let keyring_err = keyring_entry()
        .and_then(|entry| entry.set_password(password).map_err(|e| e.into()));
    session_file_save(password)?;
    #[cfg(windows)]
    {
        return keyring_err.or(Ok(()));
    }
    #[cfg(not(windows))]
    {
        Ok(())
    }
}

/// Загружает сохранённый пароль vault (если есть).
pub(crate) fn load_remembered_password() -> Option<String> {
    // Сначала локальный файл — на macOS не трогаем Keychain (иначе диалог ACL).
    if let Some(pwd) = session_file_load() {
        return Some(pwd);
    }
    #[cfg(windows)]
    if let Ok(entry) = keyring_entry() {
        if let Ok(pwd) = entry.get_password() {
            if !pwd.is_empty() {
                let _ = session_file_save(&pwd);
                return Some(pwd);
            }
        }
    }
    None
}

/// Удаляет сохранённый пароль vault.
pub(crate) fn clear_remembered_password() {
    #[cfg(windows)]
    if let Ok(entry) = keyring_entry() {
        let _ = entry.delete_credential();
    }
    session_file_clear();
}

/// Определяет сценарий разблокировки по наличию `vault.bin` и формату `void.key`.
pub(crate) fn detect_vault_unlock_kind() -> Result<VaultUnlockKind, String> {
    let vault_exists = paths::data_file(Storage::FILE).exists();
    let raw_key = Storage::read_key_blob().unwrap_or_else(|_| Vec::new());
    let key_empty = raw_key.is_empty();

    match (vault_exists, key_empty, raw_key.len()) {
        (false, true, _) => Ok(VaultUnlockKind::CreateProfile),
        (false, false, _) => Err(
            "Найден void.key без vault.bin — восстановите vault или удалите void.key.".into(),
        ),
        (true, true, _) => Err(format!(
            "Нет {} при существующем vault — добавьте void.key или восстановите файл ключа.",
            Storage::KEY_FILE
        )),
        (true, false, 32) if !Storage::is_wrapped_keyfile(&raw_key) => {
            let mut m = [0u8; 32];
            m.copy_from_slice(&raw_key);
            Ok(VaultUnlockKind::MigratePlainMaster(Zeroizing::new(m)))
        }
        (true, false, _) if Storage::is_wrapped_keyfile(&raw_key) => Ok(VaultUnlockKind::OpenWrappedKey),
        (true, false, _) => Err(
            "void.key неизвестного формата (ни 32 байта, ни VOIDKEY3/VOIDKEY2).".into(),
        ),
    }
}






