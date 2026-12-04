//! Лог клиента в файл.
//!
//! В release-сборке на Windows у процесса нет консоли
//! (`windows_subsystem = "windows"`), поэтому вывод `tracing` без файла
//! теряется целиком. Пишем в `void-client.log` **рядом с исполняемым файлом**
//! (там, где пользователь и ждёт лог), а если каталог только для чтения —
//! откатываемся в каталог данных. Дублируем в stderr (в терминале видно,
//! в GUI — просто нет handle).
//!
//! Файл ротируется по размеру: `void-client.log` → `void-client.log.1`,
//! как `node.log` у ноды. Одна предыдущая сессия сохраняется.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

pub(crate) const LOG_FILE: &str = "void-client.log";

/// 5 МБ — примерно неделя `debug` при обычной переписке.
const MAX_BYTES: u64 = 5 * 1024 * 1024;

static INIT: OnceLock<()> = OnceLock::new();

/// Включает запись лога в файл. Идемпотентно и вызывается из обоих входов:
/// нативного GUI (`run()`) и Tauri (`VoidRuntime::new()`) — иначе Tauri-сборка
/// (`app.exe`) молча живёт без лога.
pub(crate) fn init() {
    if INIT.get().is_some() {
        return;
    }
    // По умолчанию debug наших модулей и warn от libp2p: иначе в файле либо
    // ничего, либо тысячи строк yamux. RUST_LOG переопределяет.
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| {
                    tracing_subscriber::EnvFilter::new("p2p_messenger=debug,libp2p=warn")
                }),
        )
        .with_writer(LogSink::open(&crate::paths::data_dir()))
        .try_init();
    let _ = INIT.set(());
}

#[derive(Clone)]
pub(crate) struct LogSink {
    file: Option<Arc<Mutex<File>>>,
}

impl LogSink {
    /// Лог рядом с клиентом: каталог `.exe`. Если он недоступен для записи
    /// (Program Files, read-only образ), пишем в `fallback_dir` — каталог данных.
    pub(crate) fn open(fallback_dir: &Path) -> Self {
        let beside_exe = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf))
            .filter(|dir| dir_is_writable(dir));
        let dir = beside_exe.unwrap_or_else(|| fallback_dir.to_path_buf());
        Self::open_in(&dir)
    }

    /// Открывает лог в конкретном каталоге. Если файл не открылся (нет прав,
    /// диск), остаётся только stderr — клиент из-за логов не падает.
    fn open_in(dir: &Path) -> Self {
        let path = dir.join(LOG_FILE);
        let rotated = rotate_if_big(&path);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .ok()
            .map(|f| Arc::new(Mutex::new(f)));
        if file.is_some() {
            eprintln!(
                "VOID: лог — {}{}",
                path.display(),
                if rotated { " (предыдущий: void-client.log.1)" } else { "" }
            );
        }
        Self { file }
    }
}

fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(".void_log_probe");
    let ok = std::fs::write(&probe, b"ok").is_ok();
    if ok {
        let _ = std::fs::remove_file(&probe);
    }
    ok
}

fn rotate_if_big(path: &Path) -> bool {
    let too_big = std::fs::metadata(path)
        .map(|m| m.len() >= MAX_BYTES)
        .unwrap_or(false);
    too_big && std::fs::rename(path, path.with_extension("log.1")).is_ok()
}

impl Write for LogSink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Дубль в stderr: в терминале видно сразу, в GUI-сборке — no-op.
        let _ = io::stderr().write_all(buf);
        if let Some(file) = &self.file {
            if let Ok(mut f) = file.lock() {
                f.write_all(buf)?;
                // Сбрасываем сразу: при падении/убийстве процесса хвост нужен.
                f.flush()?;
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let _ = io::stderr().flush();
        if let Some(file) = &self.file {
            if let Ok(mut f) = file.lock() {
                f.flush()?;
            }
        }
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogSink {
    type Writer = LogSink;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "void-log-test-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn writes_to_file_and_rotates() {
        let dir = temp_dir("write");
        let mut sink = LogSink::open_in(&dir);
        sink.write_all(b"line one\n").unwrap();
        sink.flush().unwrap();

        let log = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(log.contains("line one"), "{log:?}");

        // Раздутый лог уходит в .log.1, новый файл стартует пустым.
        std::fs::write(dir.join(LOG_FILE), vec![b'x'; MAX_BYTES as usize]).unwrap();
        let mut rotated = LogSink::open_in(&dir);
        rotated.write_all(b"line two\n").unwrap();
        rotated.flush().unwrap();

        let log = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(log.contains("line two") && !log.contains("line one"), "{log:?}");
        assert!(dir.join("void-client.log.1").exists());

        let _ = std::fs::remove_dir_all(dir);
    }
}
