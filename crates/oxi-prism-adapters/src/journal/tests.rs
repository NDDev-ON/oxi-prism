use std::cell::{Cell, RefCell};

use serde_json::json;

use super::*;

const NOW: u64 = 1_797_951_600;
const HOUR: u64 = 3_600;

/// A journal like the one of a real host: files one after the other, one in use, and the errors
/// `(second, message)`. `journalctl` below answers only from the files it is told to open.
struct Journal {
    files: Vec<(JournalFile, u64)>,
    errors: Vec<(u64, String)>,
    calls: RefCell<Vec<Vec<String>>>,
}

impl Journal {
    /// One archived file every `file_secs`, `per_file` errors in each, from `from` to `NOW`.
    fn new(from: u64, file_secs: u64, per_file: u64) -> Self {
        let mut files = Vec::new();
        let mut errors = Vec::new();
        let mut first = from;
        while first < NOW {
            let end = (first + file_secs).min(NOW);
            let archived = end < NOW;
            let name = if archived {
                format!(
                    "system@{:032x}-{:016x}-{:016x}.journal",
                    7,
                    first,
                    first * 1_000_000
                )
            } else {
                "system.journal".to_owned()
            };
            files.push((
                JournalFile {
                    first: first_entry_secs(name.trim_end_matches(".journal")),
                    path: PathBuf::from("/var/log/journal/m").join(name),
                    written: end - 1,
                    archived,
                },
                first,
            ));
            errors.extend((0..per_file).map(|n| {
                let at = first + n * (end - first) / per_file;
                (at, format!("error {n} of the file from {first}"))
            }));
            first = end;
        }
        Self {
            files,
            errors,
            calls: RefCell::new(Vec::new()),
        }
    }

    fn list(&self) -> Vec<JournalFile> {
        self.files.iter().map(|(file, _)| file.clone()).collect()
    }

    fn journalctl(&self, args: Vec<String>) -> Result<JournalctlOutput, String> {
        let value = |flag: &str| {
            args.windows(2)
                .find(|pair| pair[0] == flag)
                .map(|pair| pair[1].clone())
        };
        let secs = |flag: &str| value(flag).map(|v| v.trim_start_matches('@').parse().unwrap());
        assert_eq!(value("-n").as_deref(), Some("+200"), "oldest entries first");
        assert!(value("--after-cursor").is_none() || value("--since").is_none());
        let open: Vec<(u64, u64)> = self
            .files
            .iter()
            .filter(|(file, _)| args.contains(&file.path.display().to_string()))
            .map(|(file, first)| (*first, file.written))
            .collect();
        let after = value("--after-cursor").map(|cursor| {
            let index = cursor.split(";i=").nth(1).unwrap();
            usize::from_str_radix(index.split(';').next().unwrap(), 16).unwrap()
        });
        let (since, until) = (
            secs("--since").unwrap_or(0),
            secs("--until").unwrap_or(u64::MAX),
        );
        let lines: Vec<String> = self
            .errors
            .iter()
            .enumerate()
            .filter(|(index, (at, _))| {
                after.is_none_or(|after| *index > after)
                    && (since..=until).contains(at)
                    && open
                        .iter()
                        .any(|(first, last)| (first..=last).contains(&at))
            })
            .take(200)
            .map(|(index, (at, message))| {
                json!({"__CURSOR": cursor(index, *at), "PRIORITY": "3",
                       "_SYSTEMD_UNIT": "app.service", "MESSAGE": message})
                .to_string()
            })
            .collect();
        self.calls.borrow_mut().push(args);
        Ok(JournalctlOutput {
            success: true,
            stdout: lines.join("\n").into_bytes(),
        })
    }

    fn read(&self, position: Position) -> JournalRead {
        block_on(read_journal_via(
            position,
            NOW,
            READ_BUDGET,
            || self.list(),
            |args, _| std::future::ready(self.journalctl(args)),
        ))
    }

    fn errors_since(&self, from: u64) -> BTreeSet<String> {
        self.errors
            .iter()
            .filter(|(at, _)| *at >= from)
            .map(|(_, message)| message.clone())
            .collect()
    }
}

fn cursor(index: usize, secs: u64) -> String {
    format!("s=11;i={index:x};b=22;m=1;t={:x};x=ab", secs * 1_000_000)
}

fn block_on<F: Future>(future: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("build test runtime")
        .block_on(future)
}

fn messages(read: &JournalRead) -> BTreeSet<String> {
    read.entries
        .iter()
        .map(|entry| entry.message.clone())
        .collect()
}

fn read_until(until: u64) -> Position {
    Position {
        cursor: None,
        read_until: Some(until),
    }
}

/// 22 December 2026: no read from 11:57 to 14:58. Then only the last 15 minutes were looked at.
#[test]
fn after_three_hours_without_a_read_no_error_is_missing() {
    let journal = Journal::new(NOW - 30 * HOUR, 780, 150);
    let gap = NOW - 3 * HOUR;
    let read = journal.read(read_until(gap));
    assert_eq!(read.error, None);
    assert_eq!(read.position.read_until, Some(NOW));
    let expected = journal.errors_since(gap);
    assert!(expected.len() > 2_000);
    assert!(messages(&read).is_superset(&expected));
    // No call opens the whole journal of 139 files.
    for call in journal.calls.borrow().iter() {
        let files = call.iter().filter(|arg| *arg == "--file").count();
        assert!(
            (1..=ARCHIVES_PER_PORTION + 1).contains(&files),
            "{files} files"
        );
    }
}

#[test]
fn a_normal_poll_opens_only_the_file_in_use_and_reads_once() {
    let journal = Journal::new(NOW - 30 * HOUR, 5_000, 40);
    let read = journal.read(read_until(NOW - 120));
    assert_eq!(read.error, None);
    let calls = journal.calls.borrow();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].iter().filter(|arg| *arg == "--file").count(), 1);
    assert!(calls[0].contains(&"/var/log/journal/m/system.journal".to_owned()));
}

#[test]
fn many_errors_in_one_second_do_not_hide_the_next_ones() {
    let mut journal = Journal::new(NOW - 600, 10_000, 1);
    journal.errors = (0..950)
        .map(|n| (NOW - 300, format!("burst {n}")))
        .collect();
    journal
        .errors
        .push((NOW - 200, "the serious one".to_owned()));
    let read = journal.read(read_until(NOW - 400));
    assert_eq!(read.error, None);
    assert_eq!(messages(&read).len(), 951);
}

#[test]
fn a_timeout_in_the_middle_keeps_what_was_read_and_the_next_poll_goes_on_there() {
    let journal = Journal::new(NOW - 30 * HOUR, 780, 150);
    let gap = NOW - 3 * HOUR;
    let calls = Cell::new(0);
    let first = block_on(read_journal_via(
        read_until(gap),
        NOW,
        READ_BUDGET,
        || journal.list(),
        |args, _| {
            calls.set(calls.get() + 1);
            std::future::ready(if calls.get() > 4 {
                Err(TIMED_OUT.to_owned())
            } else {
                journal.journalctl(args)
            })
        },
    ));
    assert_eq!(first.error.as_deref(), Some(TIMED_OUT));
    assert!(!first.entries.is_empty());
    let second = journal.read(first.position.clone());
    assert_eq!(second.error, None);
    let mut both = messages(&first);
    both.extend(messages(&second));
    assert!(both.is_superset(&journal.errors_since(gap)));
}

#[test]
fn a_poll_that_fails_at_once_does_not_move_the_position() {
    for position in [read_until(NOW - 500), Position::default()] {
        let failed = |position: Position, now: u64| {
            block_on(read_journal_via(
                position,
                now,
                READ_BUDGET,
                Vec::new,
                |_, _| std::future::ready(Err(TIMED_OUT.to_owned())),
            ))
        };
        let first = failed(position, NOW);
        assert_eq!(first.error.as_deref(), Some(TIMED_OUT));
        // Also the start of the very first poll stays where it was, hours later.
        let later = failed(first.position.clone(), NOW + 5 * HOUR);
        assert_eq!(later.position, first.position);
        assert!(first.position.read_until.is_some());
    }
}

#[test]
fn without_time_left_the_rest_is_announced_and_kept() {
    let journal = Journal::new(NOW - 30 * HOUR, 780, 150);
    let read = block_on(read_journal_via(
        read_until(NOW - HOUR),
        NOW,
        Duration::ZERO,
        || journal.list(),
        |args, _| std::future::ready(journal.journalctl(args)),
    ));
    assert!(read.error.is_some());
    assert_eq!(read.position.read_until, Some(NOW - HOUR));
}

#[test]
fn a_rotation_during_the_read_repeats_the_portion() {
    let journal = Journal::new(NOW - 2 * HOUR, 780, 20);
    let lists = Cell::new(0);
    let read = block_on(read_journal_via(
        read_until(NOW - HOUR),
        NOW,
        READ_BUDGET,
        || {
            lists.set(lists.get() + 1);
            let mut files = journal.list();
            if lists.get() == 1 {
                // Before the rotation the last archived file was the one in use.
                let index = files.len() - 2;
                files.truncate(files.len() - 1);
                files[index].path = "/var/log/journal/m/old-name.journal".into();
            }
            files
        },
        |args, _| std::future::ready(journal.journalctl(args)),
    ));
    assert_eq!(read.error, None);
    assert!(messages(&read).is_superset(&journal.errors_since(NOW - HOUR)));
}

#[test]
fn a_refused_cursor_goes_on_from_its_time() {
    let journal = Journal::new(NOW - 2 * HOUR, 780, 20);
    let position = Position {
        cursor: Some(cursor(3, NOW - 1_000)),
        read_until: Some(NOW - 1_500),
    };
    let read = block_on(read_journal_via(
        position,
        NOW,
        READ_BUDGET,
        || journal.list(),
        |args, _| {
            std::future::ready(if args.contains(&"--after-cursor".to_owned()) {
                Ok(JournalctlOutput {
                    success: false,
                    stdout: Vec::new(),
                })
            } else {
                journal.journalctl(args)
            })
        },
    ));
    assert_eq!(read.error, None);
    assert!(messages(&read).is_superset(&journal.errors_since(NOW - 1_000)));
    assert!(journal.calls.borrow()[0].contains(&format!("@{}", NOW - 1_000)));
}

#[test]
fn a_command_that_keeps_failing_is_an_error_and_ends() {
    let calls = Cell::new(0);
    let read = block_on(read_journal_via(
        Position {
            cursor: Some(cursor(1, NOW - 60)),
            read_until: Some(NOW - 120),
        },
        NOW,
        READ_BUDGET,
        Vec::new,
        |_, _| {
            calls.set(calls.get() + 1);
            std::future::ready(Ok(JournalctlOutput {
                success: false,
                stdout: Vec::new(),
            }))
        },
    ));
    assert_eq!(read.error.as_deref(), Some("journalctl exited non-zero"));
    assert_eq!(calls.get(), 2);
}

#[test]
fn the_position_is_the_newer_of_cursor_and_time_and_a_bad_cursor_is_none() {
    let at =
        |cursor: Option<String>, read_until| start_of(&Position { cursor, read_until }, NOW, false);
    let fresh = cursor(9, NOW - 30);
    assert_eq!(
        at(Some(fresh.clone()), Some(NOW - 120)),
        (Start::After(fresh), NOW - 30)
    );
    // A quiet host: the last error is old, but everything up to two minutes ago was read.
    assert_eq!(
        at(Some(cursor(9, NOW - 7_200)), Some(NOW - 120)),
        (Start::Since(NOW - 125), NOW - 125)
    );
    for bad in ["--evil", "no-time", "s=abc; t=66323c6c1e200", "s=a\n"] {
        assert_eq!(
            at(Some(bad.to_owned()), Some(NOW - 60)),
            (Start::Since(NOW - 65), NOW - 65)
        );
    }
    let future = cursor(9, NOW + CURSOR_MAX_FUTURE_SECS + 1);
    assert_eq!(at(Some(future), None).1, NOW - FIRST_POLL_LOOKBACK_SECS);
}

#[test]
fn a_long_file_of_a_user_stays_open_while_archives_are_read_in_parts() {
    let file = |name: &str, first: Option<u64>, written: u64, archived: bool| JournalFile {
        path: name.into(),
        first,
        written,
        archived,
    };
    let mut files: Vec<JournalFile> = (0..20u64)
        .map(|n| file(&format!("s@{n:02}"), Some(1_000 * n), 1_000 * n + 999, true))
        .collect();
    files.push(file("u@long", Some(500), 19_500, true));
    files.push(file("broken@", None, 19_600, true));
    files.push(file("system", None, 20_500, false));
    let portion = choose_files(&files, 3_000);
    assert_eq!(portion.until, Some(7_999));
    let names: BTreeSet<String> = portion
        .files
        .iter()
        .map(|path| path.display().to_string())
        .collect();
    let wanted = [
        "s@02", "s@03", "s@04", "s@05", "s@06", "s@07", "u@long", "broken@", "system",
    ];
    assert_eq!(names, wanted.map(str::to_owned).into());
    assert_eq!(choose_files(&files, 19_000).until, None);
}

#[test]
fn messages_that_are_no_text_are_kept_and_the_cursor_moves_over_empty_ones() {
    let lines = [
        json!({"__CURSOR": "a", "MESSAGE": [102, 97, 105, 108, 255]}),
        json!({"__CURSOR": "b", "MESSAGE": null}),
    ];
    let stdout = lines.map(|line| line.to_string()).join("\n");
    let (count, last, entries) = parse_entries(stdout.as_bytes(), &mut ContainerLines::default());
    assert_eq!((count, last.as_deref()), (2, Some("b")));
    assert_eq!(entries.len(), 1);
    assert!(entries[0].message.starts_with("fail"));
}

#[test]
fn names_of_real_files_are_understood() {
    let name = "system@1da8df38081641d9aeb54550efc07c4e-0000000000c4453b-00066339db292521";
    assert_eq!(first_entry_secs(name), Some(1_797_950_001));
    assert_eq!(first_entry_secs("user-1000"), None);
    assert_eq!(first_entry_secs("system@00066339db292521-abcdef"), None);
}

#[test]
fn a_hanging_command_is_stopped_after_its_time() {
    let error = block_on(run_journalctl_command(
        "sleep",
        &["10".to_owned()],
        Duration::from_millis(50),
    ))
    .expect_err("hanging command");
    assert_eq!(error, TIMED_OUT);
    assert_eq!(JOURNALCTL_TIMEOUT, Duration::from_secs(30));
}

#[test]
fn normal_lines_of_a_container_are_left_out_and_the_cursor_moves_over_them() {
    let line = |cursor: &str, container: Option<&str>, message: &str| {
        json!({"__CURSOR": cursor, "CONTAINER_NAME": container, "MESSAGE": message}).to_string()
    };
    let log = "2026-12-22 03:02:11.3 UTC [27] LOG:  checkpoint starting: time";
    let stdout = [
        line(
            "a",
            Some("db"),
            "2026-12-22 03:02:10.3 UTC [5] ERROR:  disk is full",
        ),
        // The same text from a service of the host was marked as an error on purpose.
        line("b", None, log),
        line("c", Some("db"), log),
    ]
    .join("\n");
    let (count, last, entries) = parse_entries(stdout.as_bytes(), &mut ContainerLines::default());
    assert_eq!((count, last.as_deref()), (3, Some("c")));
    let kept: Vec<_> = entries
        .iter()
        .filter_map(|entry| entry.cursor.as_deref())
        .collect();
    assert_eq!(kept, ["a", "b"]);
}
