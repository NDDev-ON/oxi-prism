//! Reads the errors of the systemd journal without a gap.
//!
//! `journalctl` opens every file of the journal, also when it is asked for the last minute. With
//! 100 files that are not in the page cache this took more than 40 seconds, so it is told which
//! files to open: those written since the last position. After a gap the reader goes on from that
//! position in portions of files and of entries until it has caught up. It never jumps ahead.

mod level;

use std::collections::BTreeSet;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use oxi_prism_core::alert_bridge::JournalEntry;
use serde_json::Value;
use tokio::process::Command;

use level::ContainerLines;

/// One call of `journalctl`.
pub(crate) const JOURNALCTL_TIMEOUT: Duration = Duration::from_secs(30);
/// All portions of one cycle. What is left is read in the next cycle.
const READ_BUDGET: Duration = Duration::from_secs(60);
const ENTRIES_PER_PORTION: usize = 200;
const ARCHIVES_PER_PORTION: usize = 6;
/// Only the very first poll has no position. It starts here instead of at the oldest file.
const FIRST_POLL_LOOKBACK_SECS: u64 = 900;
const OVERLAP_SECS: u64 = 5;
/// journald writes through a memory map, so the time of a file can be a little behind.
const FILE_TIME_MARGIN_SECS: u64 = 60;
const CURSOR_MAX_FUTURE_SECS: u64 = 60;
const OUTPUT_FIELDS: &str =
    "__CURSOR,_SYSTEMD_UNIT,SYSLOG_IDENTIFIER,PRIORITY,MESSAGE,CONTAINER_NAME";
const JOURNAL_DIRS: [&str; 2] = ["/var/log/journal", "/run/log/journal"];
const TIMED_OUT: &str = "journalctl timed out";

/// Up to where the journal was really read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Position {
    /// The last entry that was read.
    pub cursor: Option<String>,
    /// Everything before this second was read, also when it had no error.
    pub read_until: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct JournalRead {
    pub entries: Vec<JournalEntry>,
    pub position: Position,
    /// Why the reader did not get to the present. `entries` and `position` are valid anyway.
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct JournalFile {
    path: PathBuf,
    /// Time of the first entry, part of the name of an archived file.
    first: Option<u64>,
    written: u64,
    archived: bool,
}

#[derive(Debug, PartialEq, Eq)]
struct Portion {
    files: Vec<PathBuf>,
    /// Set when archived files are left for the next portion.
    until: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct JournalctlOutput {
    pub success: bool,
    pub stdout: Vec<u8>,
}

pub(crate) async fn read_journal(position: Position, now: u64) -> JournalRead {
    let list = || {
        JOURNAL_DIRS
            .iter()
            .flat_map(|dir| journal_files(Path::new(dir)))
            .collect()
    };
    read_journal_via(
        position,
        now,
        READ_BUDGET,
        list,
        |args, timeout| async move { run_journalctl_command("journalctl", &args, timeout).await },
    )
    .await
}

async fn read_journal_via<L, R, Fut>(
    position: Position,
    now: u64,
    budget: Duration,
    mut list_files: L,
    mut run: R,
) -> JournalRead
where
    L: FnMut() -> Vec<JournalFile>,
    R: FnMut(Vec<String>, Duration) -> Fut,
    Fut: Future<Output = Result<JournalctlOutput, String>>,
{
    let deadline = Instant::now() + budget;
    let mut read = JournalRead {
        position,
        ..JournalRead::default()
    };
    // The start of the first poll is a position too, so it does not slide while reading fails.
    if read.position.read_until.is_none() {
        read.position.read_until = Some(start_of(&read.position, now, false).1);
    }
    let mut containers = ContainerLines::default();
    let mut without_cursor = false;
    let mut rotated = false;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            read.error = Some("the journal is read in parts, more is left".to_owned());
            return read;
        }
        let (start, from) = start_of(&read.position, now, without_cursor);
        let portion = choose_files(&list_files(), from);
        let args = journalctl_args(&portion, &start);
        let output = match run(args, left.min(JOURNALCTL_TIMEOUT)).await {
            Ok(output) => output,
            Err(error) => {
                read.error = Some(error);
                return read;
            }
        };
        // A rotation renames the file in use. What was read then may lack its end.
        let present: BTreeSet<PathBuf> = list_files().into_iter().map(|file| file.path).collect();
        if portion.files.iter().any(|file| !present.contains(file)) {
            if rotated {
                read.error = Some("the journal was rotated twice while it was read".to_owned());
                return read;
            }
            rotated = true;
            continue;
        }
        if !output.success {
            // systemd can refuse a cursor that looks fine. The time of that position still works.
            if matches!(start, Start::After(_)) {
                without_cursor = true;
                continue;
            }
            read.error = Some("journalctl exited non-zero".to_owned());
            return read;
        }
        let (count, last_cursor, entries) = parse_entries(&output.stdout, &mut containers);
        read.entries.extend(entries);
        without_cursor = false;
        rotated = false;
        let moved = last_cursor.is_some() && last_cursor != read.position.cursor;
        if last_cursor.is_some() {
            read.position.cursor = last_cursor;
        }
        if count >= ENTRIES_PER_PORTION && moved {
            continue;
        }
        read.position.read_until = Some(portion.until.unwrap_or(now));
        if portion.until.is_none() {
            return read;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Start {
    After(String),
    Since(u64),
}

/// Where the next portion starts, and the second from which files are needed.
fn start_of(position: &Position, now: u64, without_cursor: bool) -> (Start, u64) {
    let read_until = position
        .read_until
        .filter(|&until| until <= now)
        .map(|until| until.saturating_sub(OVERLAP_SECS));
    let cursor = position.cursor.as_ref().and_then(|cursor| {
        let secs = parse_cursor_realtime_secs(cursor)?;
        (secs <= now.saturating_add(CURSOR_MAX_FUTURE_SECS)).then_some((cursor, secs))
    });
    match (cursor, read_until) {
        // The cursor is the newer position: a portion of entries ended there.
        (Some((cursor, secs)), until) if until.is_none_or(|until| secs >= until) => {
            if without_cursor {
                (Start::Since(secs), secs)
            } else {
                (Start::After(cursor.clone()), secs)
            }
        }
        (_, Some(until)) => (Start::Since(until), until),
        _ => {
            let first = now.saturating_sub(FIRST_POLL_LOOKBACK_SECS);
            (Start::Since(first), first)
        }
    }
}

/// The files that hold entries since `from`: those in use, and the oldest archived ones.
fn choose_files(files: &[JournalFile], from: u64) -> Portion {
    let mut needed: Vec<&JournalFile> = files
        .iter()
        .filter(|file| !file.archived || file.written.saturating_add(FILE_TIME_MARGIN_SECS) >= from)
        .collect();
    needed.sort_by(|a, b| (a.written, &a.path).cmp(&(b.written, &b.path)));
    let ends: Vec<u64> = needed
        .iter()
        .filter(|file| file.archived)
        .map(|file| file.written)
        .collect();
    // The portion has to end after its start, or the reader would stand still.
    let until = (ends.len() > ARCHIVES_PER_PORTION)
        .then(|| {
            ends[ARCHIVES_PER_PORTION - 1..]
                .iter()
                .copied()
                .find(|&end| end > from.saturating_add(OVERLAP_SECS))
        })
        .flatten()
        .filter(|&end| ends.last() != Some(&end));
    let in_portion = |file: &&&JournalFile| {
        until.is_none_or(|until| {
            !file.archived || file.written <= until || file.first.is_none_or(|first| first <= until)
        })
    };
    Portion {
        files: needed
            .iter()
            .filter(in_portion)
            .map(|file| file.path.clone())
            .collect(),
        until,
    }
}

fn journalctl_args(portion: &Portion, start: &Start) -> Vec<String> {
    let mut args: Vec<String> = Vec::new();
    for file in &portion.files {
        args.push("--file".to_owned());
        args.push(file.display().to_string());
    }
    // `+` takes the oldest entries first.
    let entries = format!("+{ENTRIES_PER_PORTION}");
    for arg in [
        "-p",
        "err",
        "-n",
        &entries,
        "-o",
        "json",
        "--output-fields",
        OUTPUT_FIELDS,
    ] {
        args.push(arg.to_owned());
    }
    args.push("--no-pager".to_owned());
    match start {
        // systemd refuses `--after-cursor` together with `--since`.
        Start::After(cursor) => args.extend(["--after-cursor".to_owned(), cursor.clone()]),
        Start::Since(secs) => args.extend(["--since".to_owned(), format!("@{secs}")]),
    }
    if let Some(until) = portion.until {
        args.extend(["--until".to_owned(), format!("@{until}")]);
    }
    args
}

/// Files of all journals below `dir`. An empty list lets `journalctl` choose by itself.
fn journal_files(dir: &Path) -> Vec<JournalFile> {
    let entries = |dir: &Path| std::fs::read_dir(dir).into_iter().flatten().flatten();
    entries(dir)
        .flat_map(|machine| entries(&machine.path()))
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let stem = name
                .strip_suffix(".journal")
                .or_else(|| name.strip_suffix(".journal~"))?;
            let written = entry.metadata().ok()?.modified().ok()?;
            Some(JournalFile {
                path: entry.path(),
                first: first_entry_secs(stem),
                written: written.duration_since(UNIX_EPOCH).ok()?.as_secs(),
                archived: stem.contains('@'),
            })
        })
        .collect()
}

/// `system@<id>-<number>-<microseconds>`, the last two in hex.
fn first_entry_secs(stem: &str) -> Option<u64> {
    let parts: Vec<&str> = stem.split_once('@')?.1.split('-').collect();
    let [_, _, micros] = parts.as_slice() else {
        return None;
    };
    u64::from_str_radix(micros, 16)
        .ok()
        .map(|micros| micros / 1_000_000)
}

/// Extract the realtime timestamp (whole unix seconds) from a systemd journal cursor's
/// `;t=<hex_microseconds>` field. Rejects empty, flag-like, duplicate `t=`, non-hex,
/// non-ASCII, control, or whitespace cursors.
pub(crate) fn parse_cursor_realtime_secs(cursor: &str) -> Option<u64> {
    if cursor.is_empty() || cursor.starts_with('-') || !cursor.bytes().all(|b| b.is_ascii_graphic())
    {
        return None;
    }
    let mut parsed_secs = None;
    for part in cursor.split(';') {
        if let Some(hex_usec) = part.strip_prefix("t=") {
            if parsed_secs.is_some()
                || hex_usec.is_empty()
                || !hex_usec.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            let usec = u64::from_str_radix(hex_usec, 16).ok()?;
            parsed_secs = Some(usec / 1_000_000);
        }
    }
    parsed_secs
}

/// Number of entries, the cursor of the last one, and the entries that have a message. Lines of
/// containers that say themselves that they are no error are counted and left out.
fn parse_entries(
    stdout: &[u8],
    containers: &mut ContainerLines,
) -> (usize, Option<String>, Vec<JournalEntry>) {
    let text = String::from_utf8_lossy(stdout);
    let mut count = 0;
    let mut last_cursor = None;
    let mut entries = Vec::new();
    for value in text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
    {
        count += 1;
        let field = |name: &str| value.get(name).and_then(Value::as_str).map(str::to_owned);
        let cursor = field("__CURSOR");
        if cursor.is_some() {
            last_cursor.clone_from(&cursor);
        }
        let Some(message) = value.get("MESSAGE").and_then(message_text) else {
            continue;
        };
        if field("CONTAINER_NAME").is_some_and(|name| containers.is_normal(&name, &message)) {
            continue;
        }
        entries.push(JournalEntry {
            cursor,
            unit: field("_SYSTEMD_UNIT")
                .or_else(|| field("SYSLOG_IDENTIFIER"))
                .unwrap_or_else(|| "unknown".to_owned()),
            priority: field("PRIORITY").unwrap_or_else(|| "3".to_owned()),
            message,
        });
    }
    (count, last_cursor, entries)
}

/// journald gives a message that is not plain text as a list of bytes.
fn message_text(message: &Value) -> Option<String> {
    let text = match message {
        Value::String(text) => text.clone(),
        Value::Array(bytes) => {
            let bytes: Option<Vec<u8>> = bytes
                .iter()
                .map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                .collect();
            String::from_utf8_lossy(&bytes?).into_owned()
        }
        _ => return None,
    };
    (!text.is_empty()).then_some(text)
}

pub(crate) async fn run_journalctl_command(
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<JournalctlOutput, String> {
    let mut cmd = Command::new(program);
    cmd.args(args).kill_on_drop(true);
    let out = tokio::time::timeout(timeout, cmd.output())
        .await
        .map_err(|_| TIMED_OUT.to_owned())?
        .map_err(|err| err.to_string())?;
    Ok(JournalctlOutput {
        success: out.status.success(),
        stdout: out.stdout,
    })
}

#[cfg(test)]
#[path = "journal/tests.rs"]
mod tests;
