//! OWASP Core Rule Set updates: download a release, verify its digest,
//! prove it loads and works with this gateway's configuration and tuning,
//! switch to it atomically, and reload the running gateway — rolling back
//! if the reload fails.
//!
//! Releases live side by side as `<dir>-<version>`; `<dir>` (e.g.
//! /usr/share/wafi/coreruleset) is a symlink to the one in use, and
//! `<dir>.previous` records the one before it.

use std::path::{Path, PathBuf};

use anyhow::{Context, bail, ensure};
use sha2::{Digest, Sha256};

use crate::config::Config;
use crate::waf::{RequestHead, Waf, WafConfig, WafMode};

const RELEASES: &str = "https://api.github.com/repos/coreruleset/coreruleset/releases";
const MAX_DOWNLOAD: usize = 64 * 1024 * 1024;

pub struct UpdateOptions {
    /// "latest" or a version such as 4.32.0.
    pub version: String,
    /// The CRS directory the gateway's [waf] rules point into.
    pub dir: PathBuf,
    pub config: PathBuf,
    /// Expected SHA-256 of the tarball (else GitHub's published digest).
    pub sha256: Option<String>,
    /// A local tarball instead of downloading (air-gapped hosts).
    pub file: Option<PathBuf>,
    /// Release API base (tests).
    pub api: Option<String>,
    pub reload: bool,
}

/// The CRS version in a directory, from its initialization rules.
pub fn installed_version(dir: &Path) -> Option<String> {
    let text = std::fs::read_to_string(dir.join("rules/REQUEST-901-INITIALIZATION.conf")).ok()?;
    // The rules' own `ver:` action (comments mention older versions).
    let start = text.find("ver:'OWASP_CRS/")? + "ver:'OWASP_CRS/".len();
    let version: String = text[start..]
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '.')
        .collect::<String>()
        .trim_end_matches('.')
        .to_string();
    (!version.is_empty()).then_some(version)
}

fn versioned(dir: &Path, version: &str) -> PathBuf {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    dir.with_file_name(format!("{name}-{version}"))
}

fn previous_marker(dir: &Path) -> PathBuf {
    let name = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_default();
    dir.with_file_name(format!("{name}.previous"))
}

/// (download URL, sha256) of a release's minimal tarball.
async fn resolve(
    http: &wafi_http::client::Client,
    api: &str,
    version: &str,
) -> anyhow::Result<(String, String, String)> {
    let url = if version == "latest" {
        format!("{api}/latest")
    } else {
        format!("{api}/tags/v{}", version.trim_start_matches('v'))
    };
    let release: serde_json::Value = http
        .get(&url)
        .header("user-agent", "wafi-gateway")
        .header("accept", "application/vnd.github+json")
        .send()
        .await?
        .error_for_status()
        .with_context(|| format!("looking up CRS release {version}"))?
        .json()
        .await?;
    let tag = release["tag_name"].as_str().context("release has no tag")?;
    let version = tag.trim_start_matches('v').to_string();
    let wanted = format!("coreruleset-{version}-minimal.tar.gz");
    let asset = release["assets"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["name"] == wanted.as_str())
        .with_context(|| format!("release {tag} has no {wanted}"))?;
    let download = asset["browser_download_url"]
        .as_str()
        .context("asset has no URL")?
        .to_string();
    let digest = asset["digest"]
        .as_str()
        .and_then(|d| d.strip_prefix("sha256:"))
        .context("release does not publish a SHA-256 digest; pass --sha256")?
        .to_string();
    Ok((version, download, digest))
}

async fn download(http: &wafi_http::client::Client, url: &str) -> anyhow::Result<Vec<u8>> {
    use futures_util::StreamExt;
    let response = http
        .get(url)
        .header("user-agent", "wafi-gateway")
        .send()
        .await?
        .error_for_status()?;
    let mut body = Vec::new();
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        ensure!(
            body.len() + chunk.len() <= MAX_DOWNLOAD,
            "download too large"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// Unpack a release tarball into `<dir>-<version>`; returns that directory.
fn unpack(tarball: &[u8], dir: &Path) -> anyhow::Result<(PathBuf, String)> {
    const MAX_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
    const MAX_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
    const MAX_UNCOMPRESSED_STREAM_BYTES: u64 = 96 * 1024 * 1024;
    const MAX_ENTRIES: usize = 4096;

    let parent = dir.parent().context("CRS directory has no parent")?;
    let staging = parent.join(format!(".crs-staging-{:016x}", wafi_common::rand::u64(..)));
    std::fs::create_dir_all(&staging)?;
    let result = (|| {
        let decoder = std::io::Read::take(
            flate2::read::GzDecoder::new(tarball),
            MAX_UNCOMPRESSED_STREAM_BYTES + 1,
        );
        let mut archive = wafi_common::tar::Archive::new(decoder);
        let mut total_bytes: u64 = 0;
        let mut entry_count: usize = 0;
        while let Some(entry) = archive
            .next_entry()
            .context("reading a CRS archive entry")?
        {
            entry_count += 1;
            ensure!(
                entry_count <= MAX_ENTRIES,
                "CRS archive exceeds maximum entry count ({MAX_ENTRIES})"
            );
            let entry_type = entry.kind;
            let raw_path = &entry.path;
            // Enforce entry type BEFORE normalizing/skipping empty paths so a
            // PAX global header (`g`) or disallowed entry with path `"."` or
            // `""` can never be silently discarded.
            match entry_type {
                wafi_common::tar::Kind::Directory | wafi_common::tar::Kind::Regular => {}
                other => {
                    anyhow::bail!(
                        "CRS archive entry {} has disallowed type {other:?}",
                        raw_path.display()
                    );
                }
            }
            let mut rel = PathBuf::new();
            for comp in raw_path.components() {
                match comp {
                    std::path::Component::Normal(part) => {
                        let s = part.to_string_lossy();
                        ensure!(!s.contains('\0'), "CRS archive entry contains NUL byte");
                        rel.push(part);
                    }
                    std::path::Component::CurDir => {}
                    std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_) => {
                        anyhow::bail!(
                            "CRS archive entry has disallowed path: {}",
                            raw_path.display()
                        );
                    }
                }
            }
            if rel.as_os_str().is_empty() {
                if entry_type == wafi_common::tar::Kind::Directory {
                    continue;
                }
                anyhow::bail!(
                    "CRS archive regular entry has empty path: {}",
                    raw_path.display()
                );
            }
            let dest = staging.join(&rel);
            match entry_type {
                wafi_common::tar::Kind::Directory => {
                    std::fs::create_dir_all(&dest)?;
                }
                wafi_common::tar::Kind::Regular => {
                    // Use PAX-aware `entry.size()` rather than USTAR `header().size()`,
                    // and enforce both declared size and actual copied bytes against the
                    // cumulative budget.
                    let size = entry.size;
                    ensure!(
                        size <= MAX_ENTRY_BYTES,
                        "CRS archive entry {} exceeds size limit ({size} bytes)",
                        rel.display()
                    );
                    ensure!(
                        total_bytes.saturating_add(size) <= MAX_TOTAL_BYTES,
                        "CRS archive exceeds unpacked size limit"
                    );
                    if let Some(p) = dest.parent() {
                        std::fs::create_dir_all(p)?;
                    }
                    // Reject duplicate entries and never follow an existing symlink.
                    let mut out = std::fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .open(&dest)
                        .with_context(|| format!("creating {}", rel.display()))?;
                    let remaining = MAX_TOTAL_BYTES.saturating_sub(total_bytes);
                    let entry_limit = MAX_ENTRY_BYTES.min(remaining);
                    let mut data = archive.data();
                    let mut limited = std::io::Read::take(&mut data, entry_limit + 1);
                    let written = std::io::copy(&mut limited, &mut out)?;
                    ensure!(
                        written <= MAX_ENTRY_BYTES,
                        "CRS archive entry {} exceeded size limit",
                        rel.display()
                    );
                    total_bytes = total_bytes.saturating_add(written);
                    ensure!(
                        total_bytes <= MAX_TOTAL_BYTES,
                        "CRS archive exceeds unpacked size limit"
                    );
                }
                other => {
                    anyhow::bail!(
                        "CRS archive entry {} has disallowed type {other:?}",
                        rel.display()
                    );
                }
            }
        }
        ensure!(
            archive.into_inner().limit() > 0,
            "CRS archive uncompressed stream exceeded safety limit"
        );
        let mut roots = std::fs::read_dir(&staging)?.filter_map(Result::ok);
        let root = roots.next().context("empty archive")?.path();
        ensure!(roots.next().is_none(), "unexpected archive layout");
        ensure!(
            root.join("crs-setup.conf.example").is_file(),
            "archive has no crs-setup.conf.example"
        );
        let rules = std::fs::read_dir(root.join("rules"))
            .context("archive has no rules directory")?
            .filter_map(Result::ok)
            .filter(|e| e.path().extension().is_some_and(|x| x == "conf"))
            .count();
        ensure!(rules >= 10, "archive has only {rules} rule files");
        let version = installed_version(&root).context("cannot tell the archive's CRS version")?;
        let target = versioned(dir, &version);
        if target.exists() {
            std::fs::remove_dir_all(&target)?;
        }
        std::fs::rename(&root, &target)?;
        set_readable(&target)?;
        Ok((target, version))
    })();
    let _ = std::fs::remove_dir_all(&staging);
    result
}

fn set_readable(dir: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    for entry in walk(dir)? {
        let meta = std::fs::symlink_metadata(&entry)?;
        ensure!(
            !meta.file_type().is_symlink(),
            "unexpected symlink in CRS directory: {}",
            entry.display()
        );
        let mode = if meta.is_dir() { 0o755 } else { 0o644 };
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(mode))?;
    }
    let root_meta = std::fs::symlink_metadata(dir)?;
    ensure!(
        !root_meta.file_type().is_symlink(),
        "unexpected symlink at CRS root: {}",
        dir.display()
    );
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn walk(dir: &Path) -> anyhow::Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = std::fs::symlink_metadata(&path)?;
        ensure!(
            !meta.file_type().is_symlink(),
            "unexpected symlink in CRS directory: {}",
            path.display()
        );
        if meta.is_dir() {
            out.extend(walk(&path)?);
        }
        out.push(path);
    }
    Ok(out)
}

/// The gateway's WAF configuration with paths under `dir` moved to `candidate`.
fn candidate_rules(config: &Config, dir: &Path, candidate: &Path) -> WafConfig {
    let base = config.waf.clone().unwrap_or(WafConfig {
        mode: WafMode::Block,
        rules: vec![dir.join("crs-setup.conf.example"), dir.join("rules/*.conf")],
    });
    WafConfig {
        mode: WafMode::Block,
        rules: base
            .rules
            .iter()
            .map(|p| match p.strip_prefix(dir) {
                Ok(rest) => candidate.join(rest),
                Err(_) => p.clone(),
            })
            .collect(),
    }
}

/// Load the candidate rules with this gateway's tuning and check that they
/// block an obvious attack and pass an ordinary request.
pub fn smoke_test(config: &Config, dir: &Path, candidate: &Path) -> anyhow::Result<()> {
    let mut trial = config.clone();
    trial.waf = Some(candidate_rules(config, dir, candidate));
    let (_, waf) = crate::security::Security::check(&trial).context("the new rules do not load")?;
    let waf: Waf = waf.context("WAF did not load")?;
    let mut headers = http::HeaderMap::new();
    headers.insert("host", "wafi.example".parse()?);
    headers.insert("accept", "*/*".parse()?);
    headers.insert("user-agent", "Mozilla/5.0".parse()?);
    let head = |uri: &'static str| RequestHead {
        method: "GET",
        uri,
        version: "HTTP/1.1",
        headers: &headers,
        authority: None,
        peer: "203.0.113.1:1".parse().unwrap(),
    };
    ensure!(
        waf.check_body(
            &head("/v1/models?id=1%27%20UNION%20SELECT%20password%20FROM%20users--"),
            b""
        )
        .is_some(),
        "the new rules do not block a basic SQL injection"
    );
    if let Some(verdict) = waf.check_body(&head("/v1/models"), b"") {
        bail!(
            "the new rules block an ordinary request (rules {})",
            verdict.rules.join(",")
        );
    }
    Ok(())
}

/// Point `dir` at `target` atomically; returns the previous target.
fn switch(dir: &Path, target: &Path) -> anyhow::Result<Option<PathBuf>> {
    let previous = match std::fs::symlink_metadata(dir) {
        Ok(meta) if meta.file_type().is_symlink() => Some(std::fs::read_link(dir)?),
        Ok(meta) if meta.is_dir() => {
            // A plain directory from an older install: keep it, versioned.
            let version = installed_version(dir).unwrap_or_else(|| "previous".into());
            let kept = versioned(dir, &version);
            if kept.exists() {
                std::fs::remove_dir_all(&kept)?;
            }
            std::fs::rename(dir, &kept)?;
            Some(kept)
        }
        Ok(_) => bail!("{} is neither a directory nor a symlink", dir.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e.into()),
    };
    let relative = target
        .file_name()
        .map(PathBuf::from)
        .context("bad target")?;
    let temp = dir.with_file_name(format!(".crs-link-{:016x}", wafi_common::rand::u64(..)));
    std::os::unix::fs::symlink(&relative, &temp)?;
    std::fs::rename(&temp, dir).context("switching the CRS symlink")?;
    Ok(previous)
}

/// Ask the running gateway to reload; Ok(false) when it is not running.
async fn reload(config: &Config) -> anyhow::Result<bool> {
    let token = wafi_common::util::read_secret(&config.admin_token_file)?;
    let url = format!("http://{}/admin/v1/security/reload", config.admin_listen);
    let response = match wafi_http::client::Client::new()
        .post(url)
        .bearer_auth(token)
        .timeout(std::time::Duration::from_secs(120))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) if e.is_connect() => return Ok(false),
        Err(e) => return Err(e.into()),
    };
    let status = response.status();
    ensure!(
        status.is_success(),
        "gateway refused the new rules ({status}): {}",
        response.text().await.unwrap_or_default()
    );
    Ok(true)
}

fn prune(dir: &Path, keep: &[&Path]) {
    let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) else {
        return;
    };
    let prefix = format!("{}-", name.to_string_lossy());
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let file = entry.file_name().to_string_lossy().to_string();
        if file.starts_with(&prefix) && path.is_dir() && !keep.iter().any(|k| *k == path) {
            let _ = std::fs::remove_dir_all(&path);
        }
    }
}

/// Download, verify, test, switch, reload. Returns a summary line.
pub async fn update(opts: &UpdateOptions) -> anyhow::Result<String> {
    let config = Config::load(&opts.config)?;
    let current = installed_version(&opts.dir);
    let http = wafi_http::client::Client::builder()
        .timeout(std::time::Duration::from_secs(300))
        .build()?;
    let (tarball, expected) = match &opts.file {
        Some(file) => (
            std::fs::read(file).with_context(|| format!("reading {}", file.display()))?,
            opts.sha256.clone(),
        ),
        None => {
            let api = opts.api.as_deref().unwrap_or(RELEASES);
            let (version, url, digest) = resolve(&http, api, &opts.version).await?;
            if current.as_deref() == Some(version.as_str()) {
                return Ok(format!("CRS {version} is already installed"));
            }
            (
                download(&http, &url).await?,
                Some(opts.sha256.clone().unwrap_or(digest)),
            )
        }
    };
    if let Some(expected) = expected {
        let actual = wafi_common::hex::encode(Sha256::digest(&tarball));
        ensure!(
            actual.eq_ignore_ascii_case(expected.trim()),
            "SHA-256 mismatch: expected {expected}, got {actual}"
        );
    }
    let (candidate, version) = unpack(&tarball, &opts.dir)?;
    if let Err(e) = smoke_test(&config, &opts.dir, &candidate) {
        if current.as_deref() != Some(version.as_str()) {
            let _ = std::fs::remove_dir_all(&candidate);
        }
        return Err(e.context(format!("CRS {version} rejected; nothing changed")));
    }
    let previous = switch(&opts.dir, &candidate)?;
    if let Some(previous) = &previous {
        let absolute = if previous.is_absolute() {
            previous.clone()
        } else {
            opts.dir.with_file_name(previous)
        };
        std::fs::write(
            previous_marker(&opts.dir),
            absolute.to_string_lossy().as_bytes(),
        )?;
    }
    if opts.reload {
        match reload(&config).await {
            Ok(true) => {}
            Ok(false) => {
                return Ok(format!(
                    "CRS {version} installed (gateway not running; it applies at the next start)"
                ));
            }
            Err(e) => {
                if let Some(previous) = &previous {
                    let back = opts
                        .dir
                        .with_file_name(previous.file_name().unwrap_or_default());
                    switch(&opts.dir, &back)?;
                    let _ = reload(&config).await;
                }
                return Err(e.context(format!("CRS {version} rolled back")));
            }
        }
    }
    let previous_path =
        previous.map(|p| opts.dir.with_file_name(p.file_name().unwrap_or_default()));
    let mut keep = vec![candidate.as_path()];
    if let Some(p) = &previous_path {
        keep.push(p.as_path());
    }
    prune(&opts.dir, &keep);
    Ok(format!(
        "CRS {} -> {version}{}",
        current.unwrap_or_else(|| "none".into()),
        if opts.reload {
            " (gateway reloaded)"
        } else {
            ""
        }
    ))
}

/// Switch back to the version in use before the last update.
pub async fn rollback(
    dir: &Path,
    config_path: &Path,
    reload_gateway: bool,
) -> anyhow::Result<String> {
    let config = Config::load(config_path)?;
    let marker = previous_marker(dir);
    let previous = PathBuf::from(
        std::fs::read_to_string(&marker)
            .with_context(|| format!("no previous version recorded ({})", marker.display()))?
            .trim(),
    );
    ensure!(previous.is_dir(), "{} no longer exists", previous.display());
    smoke_test(&config, dir, &previous)?;
    let replaced = switch(dir, &previous)?;
    if let Some(replaced) = replaced {
        std::fs::write(
            &marker,
            dir.with_file_name(replaced).to_string_lossy().as_bytes(),
        )?;
    }
    if reload_gateway {
        reload(&config).await?;
    }
    Ok(format!(
        "CRS rolled back to {}",
        installed_version(dir).unwrap_or_else(|| "unknown".into())
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gzip_tar(build: impl FnOnce(&mut tar::Builder<Vec<u8>>)) -> Vec<u8> {
        let mut tar_builder = tar::Builder::new(Vec::new());
        build(&mut tar_builder);
        let tar_bytes = tar_builder.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tar_bytes).unwrap();
        gz.finish().unwrap()
    }

    #[test]
    fn unpack_rejects_symlinks_traversal_and_duplicates() {
        let root =
            std::env::temp_dir().join(format!("wafi-crs-test-{}", wafi_common::rand::u64(..)));
        let crs_dir = root.join("crs");
        std::fs::create_dir_all(&root).unwrap();

        // Symlink inside archive must be rejected.
        let with_symlink = gzip_tar(|b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            b.append_link(&mut h, "coreruleset-4.0.0/rules/evil.conf", "/etc/passwd")
                .unwrap();
        });
        assert!(unpack(&with_symlink, &crs_dir).is_err());

        // Duplicate regular file inside archive must be rejected.
        let with_dup = gzip_tar(|b| {
            for body in [b"SecRule 1".as_slice(), b"SecRule 2".as_slice()] {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(body.len() as u64);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(&mut h, "coreruleset-4.0.0/rules/a.conf", body)
                    .unwrap();
            }
        });
        assert!(unpack(&with_dup, &crs_dir).is_err());

        // Entry count exceeding the archive entry cap (4096) must be rejected.
        let too_many = gzip_tar(|b| {
            for i in 0..=4096usize {
                let mut h = tar::Header::new_gnu();
                h.set_entry_type(tar::EntryType::Regular);
                h.set_size(0);
                h.set_mode(0o644);
                h.set_cksum();
                b.append_data(
                    &mut h,
                    format!("coreruleset-4.0.0/rules/f{i}.conf"),
                    &[][..],
                )
                .unwrap();
            }
        });
        assert!(unpack(&too_many, &crs_dir).is_err());

        // Gzip bomb expanding beyond MAX_UNCOMPRESSED_STREAM_BYTES (96 MiB) must be rejected.
        let bomb = {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            let zeros = vec![0u8; 1024 * 1024];
            for _ in 0..97 {
                std::io::Write::write_all(&mut gz, &zeros).unwrap();
            }
            gz.finish().unwrap()
        };
        assert!(unpack(&bomb, &crs_dir).is_err());

        // Non-regular/directory entries (Symlink, GlobalHeader) with an empty
        // relative path after stripping the top directory, as well as a Regular
        // file with an empty normalized path, must be rejected (not silently
        // skipped by `rel.as_os_str().is_empty()`).
        let symlink_at_root = gzip_tar(|b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Symlink);
            h.set_size(0);
            h.set_mode(0o777);
            h.set_cksum();
            b.append_link(&mut h, "coreruleset-4.0.0/", "/etc").unwrap();
        });
        assert!(unpack(&symlink_at_root, &crs_dir).is_err());

        let regular_at_root = gzip_tar(|b| {
            let mut h = tar::Header::new_gnu();
            h.set_entry_type(tar::EntryType::Regular);
            h.set_size(3);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "coreruleset-4.0.0/.", b"abc".as_slice())
                .unwrap();
        });
        assert!(unpack(&regular_at_root, &crs_dir).is_err());

        let global_hdr_at_root = gzip_tar(|b| {
            let mut h = tar::Header::new_ustar();
            h.set_entry_type(tar::EntryType::XGlobalHeader);
            h.set_size(0);
            h.set_mode(0o644);
            h.set_cksum();
            b.append_data(&mut h, "coreruleset-4.0.0/", &[][..])
                .unwrap();
        });
        assert!(unpack(&global_hdr_at_root, &crs_dir).is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
