//! The level a container writes into its own line.
//!
//! Docker gives every line of the error output the priority `err`, also `LOG:` of PostgreSQL and
//! `INFO` of Vector. Such lines are no errors and must not take the places of real ones in the
//! hourly limit. A line without a level it knows stays an error.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

static COLOURS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\x1b\[[0-9;?]*[ -/]*[@-~]").ok());

/// Where programs write their level. Only at its place in the line, never a word in the text.
static LEVELS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        // Rust programs: `2026-12-22T04:45:01.1Z  INFO vector: ...`
        r"^\d{4}-\d\d-\d\dT[\d:.]+\S*\s+(TRACE|DEBUG|INFO|WARN|ERROR)\b",
        // PostgreSQL: `2026-12-22 03:59:03.341 UTC [58794] LOG:  ...`
        r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d[.\d]* \S+ \[\d+\][^:]{0,80}?\b(DEBUG\d?|INFO|NOTICE|WARNING|LOG|ERROR|FATAL|PANIC|DETAIL|HINT|CONTEXT|STATEMENT|QUERY|LOCATION):",
        // `level=info` and the same in JSON
        r#"^(?:\S+=\S+ )*level="?(\w+)"#,
        r#"^\{(?:"[^"]*":(?:"[^"]*"|[\d.]+),)*"(?:level|severity)":\s*"(\w+)""#,
    ]
    .iter()
    .filter_map(|pattern| Regex::new(pattern).ok())
    .collect()
});

/// The parts of a message of PostgreSQL that only explain the `ERROR:` before them count as
/// normal too: the error itself is there.
const NORMAL: &[&str] = &[
    "trace",
    "debug",
    "info",
    "warn",
    "warning",
    "notice",
    "log",
    "detail",
    "hint",
    "context",
    "statement",
    "query",
    "location",
];

/// Remembers the last line of every container, because a message can have several lines.
#[derive(Debug, Default)]
pub(super) struct ContainerLines {
    normal: BTreeMap<String, bool>,
}

impl ContainerLines {
    /// `true` when the line of this container says itself that it is no error.
    pub(super) fn is_normal(&mut self, container: &str, line: &str) -> bool {
        let line = COLOURS
            .as_ref()
            .map_or_else(|| line.into(), |colours| colours.replace_all(line, ""));
        // PostgreSQL goes on with a tab. Such a line belongs to the one before it.
        if line.starts_with('\t')
            && let Some(&normal) = self.normal.get(container)
        {
            return normal;
        }
        let normal = LEVELS
            .iter()
            .find_map(|level| Some(level.captures(&line)?.get(1)?.as_str().to_ascii_lowercase()))
            .is_some_and(|level| {
                NORMAL.contains(&level.trim_end_matches(|c: char| c.is_ascii_digit()))
            });
        self.normal.insert(container.to_owned(), normal);
        normal
    }
}

#[cfg(test)]
mod tests {
    use super::ContainerLines;

    /// Synthetic container stderr lines covering common log formats.
    #[test]
    fn only_a_line_that_says_so_itself_is_no_error() {
        let is_normal = |line: &str| ContainerLines::default().is_normal("c", line);
        for normal in [
            "2026-12-22 03:02:11.341 UTC [27] LOG:  checkpoint starting: time",
            "2026-12-22 03:59:03.341 UTC [58794] STATEMENT:  INSERT INTO task_records",
            "2026-12-22 04:44:03.341 UTC [58794] DETAIL:  Process holding the lock: 1. Wait queue: 2.",
            "\u{1b}[2m2026-12-22T04:42:01.123456Z\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m \u{1b}[1mvector\u{1b}[0m: Vector has started.",
            "2026-12-22T07:10:01.1Z  WARN sink{component_kind=\"sink\"}: Request timed out.",
            "time=2026-12-22T07:10:01Z level=info msg=\"error rate is fine\"",
            r#"{"ts":1797923.4,"level":"info","msg":"no error"}"#,
        ] {
            assert!(is_normal(normal), "{normal}");
        }
        for error in [
            "2026-12-22 03:59:03.341 UTC [58794] ERROR:  canceling statement due to user request",
            "2026-12-22 07:56:03.341 UTC [58794] FATAL:  connection to client lost",
            "2026-12-22T04:45:01.1Z ERROR source{component_id=ingest_stream}: Events dropped count=200",
            "panic: runtime error: index out of range",
            "INFO is a word here and no level at its place: disk failed",
            "2026-12-22 disk failed, last LOG: none",
            r#"{"level":"fatal","msg":"out of memory"}"#,
            r#"{"msg":"\"level\":\"info\" in a text","code":1}"#,
            "\ta line without the one before it",
            "",
        ] {
            assert!(!is_normal(error), "{error}");
        }
    }

    #[test]
    fn a_line_that_goes_on_belongs_to_the_last_one_of_its_own_container() {
        let mut lines = ContainerLines::default();
        assert!(lines.is_normal(
            "db",
            "2026-12-22 03:59:03.3 UTC [5] STATEMENT:  INSERT INTO t"
        ));
        assert!(!lines.is_normal("app", "Traceback of the app"));
        assert!(lines.is_normal("db", "\t\t\tVALUES ($1, $2)"));
        assert!(!lines.is_normal("app", "\tFile \"main.py\", line 3"));
        assert!(!lines.is_normal("db", "2026-12-22 03:59:04.3 UTC [5] ERROR:  duplicate key"));
        assert!(!lines.is_normal("db", "\tin the second line"));
    }
}
