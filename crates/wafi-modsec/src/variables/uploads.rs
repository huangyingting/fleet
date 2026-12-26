//! Uploaded files kept on disk, as ModSecurity v3 keeps them
//! (`request_body_processor/multipart.cc`): with `SecUploadKeepFiles On` or
//! `SecTmpSaveUploadedFiles On`, each file part of a multipart body is
//! written to `SecUploadDir` as `<YYYYmmdd-HHMMSS>-<transaction id>-file-<6
//! random characters>`, its mode `SecUploadFileMode` (the creation mode,
//! 0600, when unset), up to `SecUploadFileLimit` files a request (no limit
//! when 0, as v3). `FILES_TMPNAMES` holds where each went, and
//! `FILES_TMP_CONTENT` what was written. The files go when the transaction
//! does, unless `SecUploadKeepFiles On`.
//!
//! The name is the engine's alone (no part of it comes from the request)
//! and each file is created new, so an upload can neither choose where it
//! lands nor overwrite a file.

use std::io::Write;
use std::path::PathBuf;

use super::collection::HashMapCollection;

/// `SecUploadKeepFiles`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KeepFiles {
    /// Files are removed with the transaction (the default).
    #[default]
    Off,
    /// Files stay.
    On,
    /// v3 accepts it and keeps nothing (it is not `On`); so here.
    RelevantOnly,
}

/// What the upload directives set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UploadConfig {
    /// `SecUploadDir`.
    pub dir: Option<PathBuf>,
    /// `SecUploadKeepFiles`.
    pub keep: KeepFiles,
    /// `SecTmpSaveUploadedFiles`.
    pub tmp_save: bool,
    /// `SecUploadFileLimit`: most files written a request; 0 for no limit.
    pub file_limit: usize,
    /// `SecUploadFileMode`, if set.
    pub mode: Option<u32>,
}

impl UploadConfig {
    /// Whether files are written at all (v3: kept, or saved for checking).
    pub fn writes_files(&self) -> bool {
        self.keep == KeepFiles::On || self.tmp_save
    }
}

/// The files one transaction wrote, and the variables naming them.
#[derive(Debug, Default)]
pub struct Uploads {
    config: std::sync::Arc<UploadConfig>,
    /// `FILES_TMPNAMES`: part name to the file's path.
    pub tmpnames: HashMapCollection,
    /// `FILES_TMP_CONTENT`: part name to what was written.
    pub tmp_content: HashMapCollection,
    written: Vec<PathBuf>,
}

impl Clone for Uploads {
    /// A copy names the same files but removes none of them: the original
    /// does.
    fn clone(&self) -> Self {
        Self {
            config: std::sync::Arc::new(UploadConfig {
                keep: KeepFiles::On,
                ..(*self.config).clone()
            }),
            tmpnames: self.tmpnames.clone(),
            tmp_content: self.tmp_content.clone(),
            written: Vec::new(),
        }
    }
}

impl Uploads {
    /// The uploads of a transaction under `config`.
    pub fn new(config: std::sync::Arc<UploadConfig>) -> Self {
        Self {
            config,
            tmpnames: HashMapCollection::default(),
            tmp_content: HashMapCollection::default(),
            written: Vec::new(),
        }
    }

    /// Write the file part `name` with `content` for transaction `id`.
    /// `Ok(false)` when the file limit is reached (nothing written), `Err`
    /// with v3's message when the file cannot be created or written.
    pub fn store(&mut self, name: &str, content: &[u8], id: &str) -> Result<bool, String> {
        let limit = self.config.file_limit;
        if limit != 0 && self.written.len() >= limit {
            return Ok(false);
        }
        let dir = self.config.dir.clone().unwrap_or_default();
        let stamp = stamp_now();
        let safe_id: String = id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            .collect();
        let mut last_error = None;
        for _ in 0..16 {
            let suffix: String = (0..6)
                .map(|_| {
                    const CHARS: &[u8] =
                        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                    char::from(CHARS[wafi_common::rand::usize(..CHARS.len())])
                })
                .collect();
            let path = dir.join(format!("{stamp}-{safe_id}-file-{suffix}"));
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(self.config.mode.unwrap_or(0o600));
            }
            match options.open(&path) {
                Ok(mut file) => {
                    // The mode exactly, whatever the umask took from it.
                    #[cfg(unix)]
                    if let Some(mode) = self.config.mode {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
                    }
                    self.written.push(path.clone());
                    file.write_all(content).map_err(|_| {
                        format!("Multipart: writing to \"{}\" failed", path.display())
                    })?;
                    let text = path.to_string_lossy().into_owned();
                    self.tmpnames.add(name.to_owned(), text);
                    self.tmp_content
                        .add(name.to_owned(), crate::bytes::text(content));
                    return Ok(true);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => {
                    last_error = Some(path);
                    break;
                }
            }
        }
        Err(format!(
            "Multipart: Failed to create file: {}",
            last_error.unwrap_or(dir).display()
        ))
    }

    /// How many files were written.
    pub fn count(&self) -> usize {
        self.written.len()
    }
}

/// The time now as `YYYYmmdd-HHMMSS`, UTC (v3 writes the local time).
fn stamp_now() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Civil date of a day count (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}{month:02}{day:02}-{:02}{:02}{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

impl Drop for Uploads {
    fn drop(&mut self) {
        if self.config.keep == KeepFiles::On {
            return;
        }
        for path in &self.written {
            let _ = std::fs::remove_file(path);
        }
    }
}
