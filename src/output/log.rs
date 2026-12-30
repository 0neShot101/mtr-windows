// SPDX-License-Identifier: GPL-2.0-only

//! Log of a trace that runs until it is stopped: one record per target and period.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::analysis::{Finding, Kind, Status};

use super::{Context, check, json, report};

/// A log file that is replaced by a new one when it reaches its size limit.
///
/// `mtr.log` is the newest file, then come `mtr.1.log`, `mtr.2.log` and so on.
pub struct LogFile {
    folder: PathBuf,
    format: Format,
    max_bytes: u64,
    /// Number of full files to keep; at least one.
    old_files: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Text,
    /// One JSON document per line.
    Json,
}

impl Format {
    fn extension(self) -> &'static str {
        match self {
            Format::Text => "log",
            Format::Json => "jsonl",
        }
    }
}

impl LogFile {
    /// Creates the folder and the file, so that a wrong path is noticed at once.
    pub fn open(folder: &Path, format: Format, max_bytes: u64, old_files: u32) -> io::Result<Self> {
        let log = Self {
            folder: folder.to_owned(),
            format,
            max_bytes,
            old_files,
        };
        log.open_file()?;

        Ok(log)
    }

    pub fn format(&self) -> Format {
        self.format
    }

    /// Adds a record and starts a new file first if the present one is full.
    pub fn append(&self, record: &str) -> io::Result<()> {
        let size = fs::metadata(self.path()).map_or(0, |metadata| metadata.len());
        let is_full = size > 0 && size + record.len() as u64 > self.max_bytes;
        let rotated = if is_full { self.rotate() } else { Ok(()) };

        // Another program may hold the file open. Keeping the record matters more than the size.
        self.open_file()?.write_all(record.as_bytes())?;
        rotated
    }

    fn open_file(&self) -> io::Result<File> {
        fs::create_dir_all(&self.folder)?;

        OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.path())
    }

    /// Moves files up to the first unused number, or over the oldest file if there is none.
    /// Stopping at the gap keeps a rotation that fails again and again from losing old files.
    fn rotate(&self) -> io::Result<()> {
        let end = (1..self.old_files)
            .find(|&number| !self.old_path(number).exists())
            .unwrap_or(self.old_files);

        for number in (1..end).rev() {
            fs::rename(self.old_path(number), self.old_path(number + 1))?;
        }

        fs::rename(self.path(), self.old_path(1))
    }

    fn path(&self) -> PathBuf {
        self.folder.join(format!("mtr.{}", self.format.extension()))
    }

    fn old_path(&self, number: u32) -> PathBuf {
        self.folder
            .join(format!("mtr.{number}.{}", self.format.extension()))
    }
}

/// The result of one target. Text shows the hops only when there is something to look into.
pub fn record(format: Format, time: &str, context: &Context<'_>, findings: &[Finding]) -> String {
    if format == Format::Json {
        let mut document = json!({ "time": time });
        document["report"] = json::report(context, Some(findings))["report"].take();
        return line(&document);
    }

    let mut text = format!("{time} {}\n", check::summary(context, findings));

    if needs_details(findings) {
        let hops = report::render(context, false);
        let diagnosis = report::render_findings("Diagnosis", findings, false);

        for line in hops.lines().chain(diagnosis.lines()) {
            if !line.is_empty() {
                text.push_str(&format!("    {line}\n"));
            }
        }
    }

    text
}

fn needs_details(findings: &[Finding]) -> bool {
    matches!(Status::of(findings), Status::Warning | Status::Critical)
        || findings
            .iter()
            .any(|finding| matches!(finding.kind, Kind::RouteChange | Kind::ProviderChange))
}

/// What the targets have in common.
pub fn comparison(format: Format, time: &str, finding: &Finding) -> String {
    match format {
        Format::Text => format!("{time} COMPARISON - {finding}\n"),
        Format::Json => line(&json!({ "time": time, "comparison": json::finding(finding) })),
    }
}

/// A period without a trace, for example because there is no network.
pub fn failure(format: Format, time: &str, message: &str) -> String {
    match format {
        Format::Text => format!("{time} UNKNOWN - {message}\n"),
        Format::Json => line(&json!({ "time": time, "error": message })),
    }
}

fn line(document: &Value) -> String {
    format!("{document}\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::Options;
    use crate::resolve::LookupCache;
    use crate::trace::fixture::{TARGET, clean, run, trace_with};
    use crate::trace::{Outcome, TraceSettings};

    /// A folder that is removed at the end of the test.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Self {
            let folder = std::env::temp_dir().join(format!("mtr-{name}-{}", std::process::id()));
            // A leftover from a crashed run may or may not exist.
            let _ = fs::remove_dir_all(&folder);
            Self(folder)
        }

        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.0.join(name)).unwrap_or_default()
        }

        fn files(&self) -> usize {
            fs::read_dir(&self.0).unwrap().count()
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn full_files_rotate_and_the_oldest_goes() {
        let folder = Folder::new("rotate");
        let log = LogFile::open(&folder.0.join("."), Format::Text, 10, 2).unwrap();

        for record in ["aaaa\n", "bbbb\n", "cccc\n", "dddd\n", "eeee\n", "ffff\n"] {
            log.append(record).unwrap();
        }

        assert_eq!(folder.read("mtr.log"), "eeee\nffff\n");
        assert_eq!(folder.read("mtr.1.log"), "cccc\ndddd\n");
        assert_eq!(folder.read("mtr.2.log"), "aaaa\nbbbb\n");

        log.append("a record larger than a file\n").unwrap();
        log.append("last\n").unwrap();
        assert_eq!(folder.read("mtr.log"), "last\n");
        assert_eq!(folder.read("mtr.1.log"), "a record larger than a file\n");
        assert_eq!(folder.read("mtr.2.log"), "eeee\nffff\n");
        assert_eq!(folder.files(), 3);
    }

    #[test]
    fn a_locked_file_loses_no_record() {
        use std::os::windows::fs::OpenOptionsExt;

        const SHARE_READ_AND_WRITE: u32 = 3;
        let folder = Folder::new("locked");
        let log = LogFile::open(&folder.0, Format::Text, 10, 3).unwrap();
        fs::write(folder.0.join("mtr.1.log"), "older\n").unwrap();
        log.append("aaaa\nbbbb\n").unwrap();

        // Without the right to delete, other programs cannot rename the file.
        let viewer = OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ_AND_WRITE)
            .open(folder.0.join("mtr.log"))
            .unwrap();

        for _ in 0..5 {
            assert!(log.append("cccc\n").is_err());
        }

        drop(viewer);
        log.append("dddd\n").unwrap();
        assert_eq!(folder.read("mtr.log"), "dddd\n");
        assert_eq!(
            folder.read("mtr.1.log"),
            format!("aaaa\nbbbb\n{}", "cccc\n".repeat(5))
        );
        assert_eq!(folder.read("mtr.2.log"), "older\n");
    }

    #[test]
    fn a_deleted_folder_is_created_again() {
        let folder = Folder::new("deleted");
        let log = LogFile::open(&folder.0, Format::Json, 10, 1).unwrap();
        fs::remove_dir_all(&folder.0).unwrap();

        log.append("{}\n").unwrap();
        assert_eq!(folder.read("mtr.jsonl"), "{}\n");
    }

    #[test]
    fn only_problems_are_logged_with_their_hops() {
        let options = Options::default();
        let names = LookupCache::default();
        let mut healthy = trace_with(TraceSettings::default());
        run(&mut healthy, 60, |_, ttl| clean(4, ttl));
        let mut lossy = trace_with(TraceSettings::default());
        run(&mut lossy, 60, |round, ttl| match ttl {
            3.. if round % 4 == 0 => (Outcome::TimedOut, 0),
            _ => clean(4, ttl),
        });
        let context = |trace| Context {
            options: &options,
            trace,
            names: &names,
            target_name: "host",
            local_host: "pc",
            local_address: TARGET,
        };
        let healthy = context(&healthy);
        let lossy = context(&lossy);

        let text = record(Format::Text, "now", &healthy, &healthy.diagnose());
        assert!(text.starts_with("now OK - host: No problems found"));
        assert_eq!(text.lines().count(), 1);

        let text = record(Format::Text, "now", &lossy, &lossy.diagnose());
        assert!(text.starts_with("now CRITICAL - host: 25% packet loss"));
        assert!(text.lines().skip(1).all(|line| line.starts_with("    ")));
        assert!(text.contains("80.0.0.3"));

        let text = record(Format::Json, "now", &lossy, &lossy.diagnose());
        let document: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(text.lines().count(), 1);
        assert_eq!(document["time"], "now");
        assert_eq!(document["report"]["diagnosis"]["status"], "critical");
        assert_eq!(document["report"]["hubs"].as_array().unwrap().len(), 4);
    }
}
