// SPDX-License-Identifier: GPL-2.0-only

//! Starts mtr without a window and stops an mtr that writes a log.
//!
//! An mtr that logs owns a named system event for its folder. The event keeps a second mtr from
//! writing to the same files, and `--stop` signals it. It vanishes with the process, so a crash
//! leaves nothing behind.

use std::ffi::OsString;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::Sender;
use std::thread;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, DETACHED_PROCESS, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent,
    WaitForSingleObject,
};

use crate::probe;
use crate::session::Event;

/// Tells a started process that it is the background one.
const CHILD_VARIABLE: &str = "MTR_BACKGROUND_CHILD";
const READY: &str = "ready";
/// The last record may wait for lookups and for answers still on the way.
const STOP_PATIENCE: Duration = Duration::from_secs(20);
const STOP_POLL: Duration = Duration::from_millis(100);

#[derive(Debug)]
pub enum BackgroundError {
    Folder {
        path: PathBuf,
        source: io::Error,
    },
    AlreadyLogging(PathBuf),
    NotLogging(PathBuf),
    StillLogging(PathBuf),
    Start(io::Error),
    /// The background process ended early with this message.
    Failed(String),
    Signal(io::Error),
}

impl fmt::Display for BackgroundError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Folder { path, source } => write!(
                formatter,
                "cannot use the folder {}: {}",
                path.display(),
                probe::io_error_text(source)
            ),
            Self::AlreadyLogging(path) => write!(
                formatter,
                "another mtr already writes logs to {}; stop it with --stop or use another folder",
                path.display()
            ),
            Self::NotLogging(path) => {
                write!(formatter, "no mtr writes logs to {}", path.display())
            }
            Self::StillLogging(path) => write!(
                formatter,
                "the mtr that writes logs to {} has not stopped yet",
                path.display()
            ),
            Self::Start(source) => write!(
                formatter,
                "cannot start in the background: {}",
                probe::io_error_text(source)
            ),
            Self::Failed(message) => formatter.write_str(message),
            Self::Signal(source) => write!(
                formatter,
                "cannot use the stop signal: {}",
                probe::io_error_text(source)
            ),
        }
    }
}

impl std::error::Error for BackgroundError {}

type Result<T, E = BackgroundError> = std::result::Result<T, E>;

pub fn is_child() -> bool {
    std::env::var_os(CHILD_VARIABLE).is_some()
}

/// Tells the process that started this one that the trace is running.
pub fn announce_ready() {
    if !is_child() {
        return;
    }

    let mut output = io::stdout().lock();
    // If the starting process is gone, the trace should go on all the same.
    let _ = writeln!(output, "{READY}").and_then(|()| output.flush());
}

/// Starts mtr again with the same arguments but without a window. Returns its process number
/// once it is tracing, so that mistakes are reported here and not lost.
pub fn start(arguments: &[OsString]) -> Result<u32> {
    keep_standard_handles().map_err(BackgroundError::Start)?;

    let program = std::env::current_exe().map_err(BackgroundError::Start)?;
    let mut child = Command::new(program)
        .args(arguments)
        .env(CHILD_VARIABLE, "1")
        .creation_flags(DETACHED_PROCESS)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(BackgroundError::Start)?;

    let mut line = String::new();

    if let Some(output) = child.stdout.take() {
        BufReader::new(output)
            .read_line(&mut line)
            .map_err(BackgroundError::Start)?;
    }

    if line.trim_end() == READY {
        return Ok(child.id());
    }

    let mut message = String::new();

    if let Some(mut errors) = child.stderr.take() {
        errors
            .read_to_string(&mut message)
            .map_err(BackgroundError::Start)?;
    }

    child.wait().map_err(BackgroundError::Start)?;
    let message = message.trim_end();
    let message = message.strip_prefix("mtr: ").unwrap_or(message);

    Err(BackgroundError::Failed(message.to_owned()))
}

/// Keeps the background process from inheriting our own output. A script that captures the
/// output would otherwise wait until the background process ends.
fn keep_standard_handles() -> io::Result<()> {
    let handles = [
        io::stdin().as_raw_handle(),
        io::stdout().as_raw_handle(),
        io::stderr().as_raw_handle(),
    ];

    for handle in handles.into_iter().filter(|handle| !handle.is_null()) {
        // SAFETY: the standard handles stay open for the life of the process.
        let status = unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };

        if status == 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

/// Claims an existing log folder and ends the trace when `--stop` asks for it.
pub fn claim(folder: &Path, events: Sender<Event>) -> Result<()> {
    let name = event_name(folder)?;
    // SAFETY: the name is null-terminated and outlives the call; null attributes are allowed.
    let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, name.as_ptr()) };
    let error = io::Error::last_os_error();
    let signal = own(handle).ok_or_else(|| BackgroundError::Signal(copy(&error)))?;

    if is_error(&error, ERROR_ALREADY_EXISTS) {
        return Err(BackgroundError::AlreadyLogging(folder.to_owned()));
    }

    thread::Builder::new()
        .name("stop".to_owned())
        .spawn(move || {
            // SAFETY: the thread owns the handle, so it is open during the wait.
            let result = unsafe { WaitForSingleObject(signal.as_raw_handle(), INFINITE) };

            if result == WAIT_OBJECT_0 {
                // A closed channel means that the program is ending anyway.
                let _ = events.send(Event::Interrupt);
            }

            // The folder stays claimed until the process has written its last record.
            std::mem::forget(signal);
        })
        .map(drop)
        .map_err(BackgroundError::Signal)
}

/// Stops the mtr that writes logs to a folder and waits until it has ended.
pub fn stop(folder: &Path) -> Result<()> {
    let name = event_name(folder)?;
    let signal =
        open_signal(&name)?.ok_or_else(|| BackgroundError::NotLogging(folder.to_owned()))?;

    // SAFETY: the handle is open and allows changing the event.
    if unsafe { SetEvent(signal.as_raw_handle()) } == 0 {
        return Err(BackgroundError::Signal(io::Error::last_os_error()));
    }

    // Our own handle would keep the event alive.
    drop(signal);
    let deadline = Instant::now() + STOP_PATIENCE;

    while open_signal(&name)?.is_some() {
        if Instant::now() >= deadline {
            return Err(BackgroundError::StillLogging(folder.to_owned()));
        }

        thread::sleep(STOP_POLL);
    }

    Ok(())
}

fn open_signal(name: &[u16]) -> Result<Option<OwnedHandle>> {
    // SAFETY: the name is null-terminated and outlives the call.
    let handle = unsafe { OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr()) };
    let error = io::Error::last_os_error();

    match own(handle) {
        Some(signal) => Ok(Some(signal)),
        None if is_error(&error, ERROR_FILE_NOT_FOUND) => Ok(None),
        None => Err(BackgroundError::Signal(error)),
    }
}

fn own(handle: HANDLE) -> Option<OwnedHandle> {
    if handle.is_null() {
        return None;
    }

    // SAFETY: the caller just received this handle from the system and nothing else owns it.
    Some(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn is_error(error: &io::Error, code: u32) -> bool {
    error.raw_os_error() == Some(code as i32)
}

fn copy(error: &io::Error) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error().unwrap_or_default())
}

/// Event name for a folder, however its path is written. The global namespace makes it visible
/// to all sessions of the computer, such as remote ones and scheduled tasks.
fn event_name(folder: &Path) -> Result<Vec<u16>> {
    let path = folder
        .canonicalize()
        .map_err(|source| BackgroundError::Folder {
            path: folder.to_owned(),
            source,
        })?;
    let hash = hash(&path.to_string_lossy().to_lowercase());

    Ok(format!("Global\\mtr-windows-log-{hash:016x}\0")
        .encode_utf16()
        .collect())
}

/// FNV-1a. Unlike the hasher of the standard library, it never changes between versions.
fn hash(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use super::*;

    #[test]
    fn a_folder_has_one_owner_that_can_be_stopped() {
        let folder = std::env::temp_dir().join(format!("mtr-claim-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let (sender, events) = mpsc::channel();

        assert!(matches!(
            open_signal(&event_name(&folder).unwrap()),
            Ok(None)
        ));
        assert!(matches!(stop(&folder), Err(BackgroundError::NotLogging(_))));

        claim(&folder, sender.clone()).unwrap();
        let other_spelling = PathBuf::from(folder.to_string_lossy().to_uppercase()).join(".");
        assert!(matches!(
            claim(&other_spelling, sender),
            Err(BackgroundError::AlreadyLogging(_))
        ));

        let signal = open_signal(&event_name(&other_spelling).unwrap())
            .unwrap()
            .unwrap();
        // SAFETY: the handle is open and allows changing the event.
        assert_ne!(unsafe { SetEvent(signal.as_raw_handle()) }, 0);
        assert!(matches!(
            events.recv_timeout(Duration::from_secs(5)),
            Ok(Event::Interrupt)
        ));

        std::fs::remove_dir(&folder).unwrap();
    }
}
