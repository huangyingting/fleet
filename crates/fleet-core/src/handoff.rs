//! Reloads and upgrades without dropping a connection, the way nginx and
//! HAProxy do: on SIGUSR2 the running gateway starts its successor (the
//! binary at its original path, so an upgrade takes effect) and hands it the
//! listening sockets. The kernel queues new connections on those sockets
//! throughout, so none is refused. Once the successor is serving it tells
//! its predecessor through a pipe; the predecessor makes it systemd's main
//! process, stops accepting and lets its in-flight requests finish. If the
//! successor fails to start (a bad configuration, say), the running gateway
//! carries on as before.
//!
//! `fleet-gateway reload` (systemd's ExecReload) checks the configuration,
//! sends the signal and waits for the outcome, which the gateway writes to
//! `/run/fleet-gateway/handoff`.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, bail};

const LISTEN_FDS: &str = "FLEET_LISTEN_FDS";
const READY_FD: &str = "FLEET_READY_FD";
/// Where the outcome of the last handoff is written
/// (`FLEET_HANDOFF_STATUS` overrides it).
const STATUS_FILE: &str = "/run/fleet-gateway/handoff";

/// Where a handoff's outcome is recorded: the service's runtime directory
/// (systemd's RuntimeDirectory), or, where that cannot be written (a
/// gateway run by hand), a file of the user's in the temporary directory.
/// The gateway and `fleet-gateway reload` find the same one.
fn status_file() -> PathBuf {
    if let Some(path) = std::env::var_os("FLEET_HANDOFF_STATUS") {
        return PathBuf::from(path);
    }
    let default = PathBuf::from(STATUS_FILE);
    let writable = default.parent().is_some_and(|dir| {
        let Ok(dir) = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes()) else {
            return false;
        };
        // SAFETY: access(2) on a NUL-terminated path.
        unsafe { libc::access(dir.as_ptr(), libc::W_OK) == 0 }
    });
    if writable {
        default
    } else {
        // SAFETY: getuid(2) cannot fail.
        let uid = unsafe { libc::getuid() };
        std::env::temp_dir().join(format!("fleet-gateway-{uid}-reload-status"))
    }
}
/// How long a successor may take to start (WAF rules and the
/// prompt-injection model load first).
const READY_TIMEOUT: Duration = Duration::from_secs(120);

/// The listening socket `name` (public, admin, redirect): inherited from a
/// predecessor when it is bound to `addr`, otherwise bound afresh.
pub fn listener(name: &str, addr: SocketAddr) -> std::io::Result<TcpListener> {
    if let Some(fd) = inherited(name) {
        // SAFETY: the predecessor passed this descriptor for this listener;
        // nothing else in the process owns it.
        let listener = unsafe { TcpListener::from_raw_fd(fd) };
        let bound = listener.local_addr()?;
        if bound == addr || (addr.port() == 0 && bound.ip() == addr.ip()) {
            listener.set_nonblocking(true)?;
            deepen_backlog(&listener);
            tracing::info!(listener = name, %addr, "listening socket taken over from the previous process");
            return Ok(listener);
        }
        // The configuration moved the listener: the old socket closes.
        tracing::info!(listener = name, from = %bound, to = %addr, "listener moved");
    }
    let listener = TcpListener::bind(addr)?;
    listener.set_nonblocking(true)?;
    deepen_backlog(&listener);
    Ok(listener)
}

/// Connections the kernel may hold for `accept` (std binds with 128):
/// bursts of new connections are queued, not dropped (capped by
/// net.core.somaxconn; nginx asks for 511, Go servers for somaxconn).
const BACKLOG: i32 = 4096;

fn deepen_backlog(listener: &TcpListener) {
    // SAFETY: listen(2) on a descriptor this listener owns; calling it again
    // on a listening socket only changes the backlog.
    unsafe {
        libc::listen(listener.as_raw_fd(), BACKLOG);
    }
}

/// The UDP socket `name` (HTTP/3), inherited or bound like [`listener`].
pub fn udp_socket(name: &str, addr: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
    if let Some(fd) = inherited(name) {
        // SAFETY: as in `listener`.
        let socket = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
        if socket.local_addr()? == addr {
            tracing::info!(socket = name, %addr, "UDP socket taken over from the previous process");
            return Ok(socket);
        }
    }
    std::net::UdpSocket::bind(addr)
}

fn inherited(name: &str) -> Option<RawFd> {
    std::env::var(LISTEN_FDS).ok()?.split(',').find_map(|pair| {
        pair.split_once('=')
            .filter(|(n, _)| *n == name)?
            .1
            .parse()
            .ok()
    })
}

/// Tell the predecessor (if any) that this process is serving.
pub fn announce_ready() {
    let Some(fd) = std::env::var(READY_FD)
        .ok()
        .and_then(|v| v.parse::<RawFd>().ok())
    else {
        notify("READY=1");
        return;
    };
    // SAFETY: the predecessor passed the write end of its pipe; only this
    // function uses it, once.
    let mut pipe = unsafe { std::fs::File::from_raw_fd(fd) };
    let _ = pipe.write_all(b"1");
    // SAFETY: as above; the variables are not read again.
    unsafe {
        std::env::remove_var(READY_FD);
        std::env::remove_var(LISTEN_FDS);
    }
    notify("READY=1");
}

/// Send a message to systemd (no-op outside a Type=notify service).
pub fn notify(message: &str) {
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let Ok(socket) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    let bytes = path.as_encoded_bytes();
    let result = if let Some(name) = bytes.strip_prefix(b"@") {
        // Abstract socket namespace.
        use std::os::linux::net::SocketAddrExt;
        std::os::unix::net::SocketAddr::from_abstract_name(name)
            .and_then(|addr| socket.send_to_addr(message.as_bytes(), &addr))
    } else {
        socket.send_to(message.as_bytes(), Path::new(&path))
    };
    if let Err(e) = result {
        tracing::debug!(error = %e, "sd_notify failed");
    }
}

/// Start the successor with these listeners and wait until it serves.
/// Returns its process ID.
pub fn start_successor(listeners: &[(&str, RawFd)]) -> anyhow::Result<u32> {
    use std::os::unix::process::CommandExt;
    let mut fds = [0 as RawFd; 2];
    // SAFETY: pipe2 fills two descriptors on success.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        bail!("pipe: {}", std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created and are owned here.
    let (read_end, write_end) =
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    // The binary at the path this process was started from: a new version
    // installed there is what starts.
    let mut args = std::env::args_os();
    let program = args.next().context("no program path")?;
    let inherit: Vec<RawFd> = listeners
        .iter()
        .map(|(_, fd)| *fd)
        .chain([write_end.as_raw_fd()])
        .collect();
    let mut command = std::process::Command::new(&program);
    command
        .args(args)
        .env(
            LISTEN_FDS,
            listeners
                .iter()
                .map(|(n, fd)| format!("{n}={fd}"))
                .collect::<Vec<_>>()
                .join(","),
        )
        .env(READY_FD, write_end.as_raw_fd().to_string());
    // SAFETY: only async-signal-safe calls (fcntl) between fork and exec.
    unsafe {
        command.pre_exec(move || {
            for &fd in &inherit {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("starting {}", program.to_string_lossy()))?;
    drop(write_end);
    // Wait for "ready", or for the pipe to close without it (the successor
    // exited), or for the time limit.
    let mut pipe = std::fs::File::from(read_end);
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut byte = [0u8; 1];
        let _ = tx.send(matches!(pipe.read(&mut byte), Ok(1)));
    });
    match rx.recv_timeout(READY_TIMEOUT) {
        Ok(true) => Ok(child.id()),
        outcome => {
            let _ = child.kill();
            let status = child.wait().ok();
            if outcome.is_err() {
                bail!(
                    "the new process did not become ready within {} s",
                    READY_TIMEOUT.as_secs()
                );
            }
            bail!(
                "the new process exited before serving ({})",
                status.map_or("unknown".into(), |s| s.to_string())
            );
        }
    }
}

/// Record the outcome of a handoff for `fleet-gateway reload`.
pub fn record(outcome: &str) {
    let path = status_file();
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = std::fs::write(&path, format!("{outcome}\n"));
}

/// `fleet-gateway reload`: signal the running gateway (process `pid`) and
/// wait for its handoff's outcome.
pub fn request_reload(pid: i32) -> anyhow::Result<String> {
    let status = status_file();
    let before = std::fs::metadata(&status).and_then(|m| m.modified()).ok();
    // SAFETY: plain kill(2).
    if unsafe { libc::kill(pid, libc::SIGUSR2) } != 0 {
        bail!(
            "signalling process {pid}: {}",
            std::io::Error::last_os_error()
        );
    }
    let deadline = std::time::Instant::now() + READY_TIMEOUT + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
        let modified = std::fs::metadata(&status).and_then(|m| m.modified()).ok();
        if modified.is_some() && modified != before {
            let outcome = std::fs::read_to_string(&status)?.trim().to_string();
            if let Some(reason) = outcome.strip_prefix("failed: ") {
                bail!("reload failed, the gateway keeps running as before: {reason}");
            }
            return Ok(outcome);
        }
    }
    bail!(
        "no answer from the gateway within {} s",
        (READY_TIMEOUT + Duration::from_secs(10)).as_secs()
    )
}
