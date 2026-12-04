//! Лог клиента в файл.
//!
//! В release-сборке на Windows у процесса нет консоли
//! (`windows_subsystem = "windows"`), поэтому вывод `tracing` без файла
//! теряется целиком. Пишем в `<каталог данных>/void-client.log` и дублируем
//! в stderr (в терминале он виден, в GUI — просто нет handle).
//!
//! Файл ротируется по размеру: `void-client.log` → `void-client.log.1`,
//! как `node.log` у ноды. Одна предыдущая сессия сохраняется.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

pub(crate) const LOG_FILE: &str = "void-client.log";

/// 5 МБ — примерно неделя `debug` при обычной переписке.
const MAX_BYTES: u64 = 5 * 1024 * 1024;

#[derive(Clone)]
pub(crate) struct LogSink {
    file: Option<Arc<Mutex<File>>>,
}

impl LogSink {
    /// Открывает лог в каталоге данных. Если файл не открылся (нет прав,
    /// диск), остаётся только stderr — клиент из-за логов не падает.
    pub(crate) fn open(dir: &Path) -> Self {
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
        let mut sink = LogSink::open(&dir);
        sink.write_all(b"line one\n").unwrap();
        sink.flush().unwrap();

        let log = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(log.contains("line one"), "{log:?}");

        // Раздутый лог уходит в .log.1, новый файл стартует пустым.
        std::fs::write(dir.join(LOG_FILE), vec![b'x'; MAX_BYTES as usize]).unwrap();
        let mut rotated = LogSink::open(&dir);
        rotated.write_all(b"line two\n").unwrap();
        rotated.flush().unwrap();

        let log = std::fs::read_to_string(dir.join(LOG_FILE)).unwrap();
        assert!(log.contains("line two") && !log.contains("line one"), "{log:?}");
        assert!(dir.join("void-client.log.1").exists());

        let _ = std::fs::remove_dir_all(dir);
    }
}
