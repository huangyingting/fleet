//! `@inspectFile`: an external program approves the value (ModSecurity v3's
//! `operators/inspect_file.cc`). The program gets the value as its one
//! argument; output starting with `1` approves it (no match); any other
//! output, none, or a program that cannot run is a match (the value is not
//! approved). A value with a NUL byte cannot be passed whole and is not
//! approved either. CRS-era rules run it on `FILES_TMPNAMES` to scan
//! uploads.
//!
//! Beyond v3: the program is killed after [`TIMEOUT`] (no verdict, a
//! match), and at most [`MAX_OUTPUT`] bytes of its output are read. The
//! program runs in the request's thread, as in v3: a rule set that uses it
//! is choosing to wait for it. v3's Lua approvers are not supported (the
//! rule is refused at load).

use std::io::Read;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::Duration;

use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};

/// How long a program may take.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// How much of its output is read.
pub const MAX_OUTPUT: u64 = 4096;

/// The `@inspectFile` operator.
pub struct InspectFileOperator {
    program: PathBuf,
}

impl InspectFileOperator {
    /// The operator running `program` (resolved beside the rule file).
    pub fn new(program: &str) -> Result<Self> {
        let path = PathBuf::from(program.trim());
        if path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("lua"))
        {
            return Err(Error::parse(
                format!("@inspectFile {program}: Lua scripts are not supported"),
                "",
            ));
        }
        if !path.is_file() {
            return Err(Error::parse(
                format!("@inspectFile: failed to open file: {program}"),
                "",
            ));
        }
        Ok(Self { program: path })
    }

    /// The program's verdict on `value`: `true` for a match (not approved).
    fn rejects(&self, value: &[u8]) -> bool {
        if value.contains(&0) {
            return true;
        }
        #[cfg(unix)]
        let argument = {
            use std::os::unix::ffi::OsStrExt;
            std::ffi::OsStr::from_bytes(value).to_os_string()
        };
        #[cfg(not(unix))]
        let argument = String::from_utf8_lossy(value).into_owned();
        let child = Command::new(&self.program)
            .arg(argument)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn();
        let Ok(mut child) = child else {
            return true;
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return true;
        };
        // Read in a thread, so the wait can end at the timeout.
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut output = Vec::new();
            let read = stdout.take(MAX_OUTPUT).read_to_end(&mut output);
            let _ = sender.send(read.map(|_| output));
        });
        match receiver.recv_timeout(TIMEOUT) {
            Ok(Ok(output)) => {
                let _ = child.wait();
                output.first() != Some(&b'1')
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                true
            }
        }
    }
}

impl Operator for InspectFileOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        let bytes = crate::bytes::request_bytes(value);
        if self.rejects(&bytes) {
            OperatorResult::matched(value.to_string())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "inspectFile"
    }
}
