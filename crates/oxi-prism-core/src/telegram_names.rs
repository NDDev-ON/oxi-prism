//! The morning digest for a reader who prefers friendly host and probe names instead of IDs.
//!
//! Used when `[modules.telegram.names]` has entries. Any ID without a configured name is only counted.

use std::collections::{BTreeMap, BTreeSet};

use crate::hash::sha256_hex;
use crate::inventory::HostAvailability;
use crate::report::{
    HostHealthState, OpenObserveHealthState, PrismReport, ProbeFreshnessState, ReportHostSummary,
    ReportStatus,
};
use crate::scrub::Scrubber;
use crate::telegram::{
    DigestLocale, MAX_DIGEST_BLOCK_LINES, MAX_DIGEST_LINE_CHARS, RenderedTelegramDigest,
    TELEGRAM_MAX_MESSAGE_CHARS, clamp_telegram_message_with_suffix, format_digest_header_timestamp,
    format_sentry_24h_breakdown, render_template, sanitize_digest_text, truncate_digest_item,
};

const MAX_NAMES: usize = 6;

/// Render the same report as `digest`, using configured display names and short sentences instead of raw IDs.
pub fn with_names(
    digest: RenderedTelegramDigest,
    report: &PrismReport,
    names: &BTreeMap<String, String>,
    locale: DigestLocale,
    scrubber: &Scrubber,
) -> RenderedTelegramDigest {
    let t = locale.strings();
    let clean = |text: &str| {
        sanitize_digest_text(&truncate_digest_item(text, MAX_DIGEST_LINE_CHARS), scrubber)
    };
    let header_timestamp = clean(&format_digest_header_timestamp(
        &digest.utc_day,
        report.probe_freshness.reference_time_unix_secs,
    ));
    let mut lines = vec![
        format!(
            "<b>{}</b>",
            render_template(&t.header_title, &[("timestamp", &header_timestamp)])
        ),
        match digest.report_status {
            ReportStatus::Ok => t.named_status_ok.clone(),
            ReportStatus::Degraded => t.named_status_degraded.clone(),
        },
    ];
    for warning in &report.openobserve.digest_warnings {
        lines.push(format!("⚠️ <b>{}</b>", clean(warning)));
    }
    for block in &report.openobserve.digest_blocks {
        lines.push(format!("\n<b>{}</b>", clean(&block.title)));
        let shown = block.lines.iter().filter(|line| !line.trim().is_empty());
        for line in shown.take(MAX_DIGEST_BLOCK_LINES) {
            lines.push(format!("• {}", clean(line.trim())));
        }
    }
    lines.push(format!("\n<b>{}</b>", t.named_section_infra));
    let list = |ids: BTreeSet<&str>| clean(&named(&ids, names, locale));
    lines.extend(hosts(report, locale, &list));
    lines.extend(probes(report, locale, &list));
    lines.extend(errors(report, locale));
    if !report.openobserve.digest_lines.is_empty() {
        lines.push(format!("\n<b>{}</b>", t.named_section_queries));
        for line in &report.openobserve.digest_lines {
            lines.push(format!("• {}", clean(line)));
        }
    }
    let (text, truncated) = clamp_telegram_message_with_suffix(
        &lines.join("\n"),
        TELEGRAM_MAX_MESSAGE_CHARS,
        &t.truncated_suffix,
    );
    RenderedTelegramDigest {
        locale,
        content_digest: sha256_hex(text.as_bytes()),
        char_count: text.chars().count(),
        truncated,
        text,
        ..digest
    }
}

/// Format a set of IDs using display names, e.g. `primary server, edge node and 2 more`.
fn named(ids: &BTreeSet<&str>, names: &BTreeMap<String, String>, locale: DigestLocale) -> String {
    let t = locale.strings();
    let known: BTreeSet<&str> = ids
        .iter()
        .filter_map(|id| names.get(*id).map(String::as_str))
        .collect();
    let shown: Vec<&str> = known.iter().take(MAX_NAMES).copied().collect();
    let unknown = ids.iter().filter(|id| !names.contains_key(**id)).count();
    let more = known.len() - shown.len() + unknown;
    match (shown.is_empty(), more) {
        (_, 0) => shown.join(", "),
        (true, more) => {
            let count = more.to_string();
            render_template(&t.named_unnamed_only, &[("count", &count)])
        }
        (false, more) => {
            let shown_str = shown.join(", ");
            let more_str = more.to_string();
            render_template(
                &t.named_and_more,
                &[("shown", &shown_str), ("more", &more_str)],
            )
        }
    }
}

fn hosts(
    report: &PrismReport,
    locale: DigestLocale,
    list: &dyn Fn(BTreeSet<&str>) -> String,
) -> Vec<String> {
    let t = locale.strings();
    let of = |availability: HostAvailability| -> Vec<&ReportHostSummary> {
        report
            .hosts
            .iter()
            .filter(|host| host.availability == availability)
            .collect()
    };
    let in_state = |hosts: &[&ReportHostSummary], states: &[HostHealthState]| -> Vec<String> {
        hosts
            .iter()
            .filter(|host| states.contains(&host.health))
            .map(|host| host.id.clone())
            .collect()
    };
    let ids = |ids: &[String]| list(ids.iter().map(String::as_str).collect());
    let mut lines = Vec::new();
    let servers = of(HostAvailability::AlwaysOn);
    if !servers.is_empty() {
        let bad = in_state(&servers, &[HostHealthState::Degraded]);
        let unseen = in_state(
            &servers,
            &[HostHealthState::Unknown, HostHealthState::Unmonitored],
        );
        let good = in_state(&servers, &[HostHealthState::Healthy])
            .len()
            .to_string();
        let total = servers.len().to_string();
        let mut line = format!(
            "• {}",
            render_template(&t.named_servers_line, &[("ok", &good), ("total", &total)])
        );
        if !bad.is_empty() {
            let bad_list = ids(&bad);
            line.push_str(&render_template(
                &t.named_suffix_degraded,
                &[("list", &bad_list)],
            ));
        }
        if !unseen.is_empty() {
            let unseen_list = ids(&unseen);
            line.push_str(&render_template(
                &t.named_suffix_no_data,
                &[("list", &unseen_list)],
            ));
        }
        lines.push(line);
    }
    let intermittent = of(HostAvailability::Intermittent);
    if !intermittent.is_empty() {
        let asleep = in_state(&intermittent, &[HostHealthState::Sleeping]);
        let bad = in_state(&intermittent, &[HostHealthState::Degraded]);
        let good = in_state(&intermittent, &[HostHealthState::Healthy]).len();
        let online = (good + bad.len()).to_string();
        let sleeping = asleep.len().to_string();
        let mut line = format!(
            "• {}",
            render_template(
                &t.named_intermittent_line,
                &[("online", &online), ("sleeping", &sleeping)],
            )
        );
        if !bad.is_empty() {
            let bad_list = ids(&bad);
            line.push_str(&render_template(
                &t.named_suffix_degraded,
                &[("list", &bad_list)],
            ));
        }
        lines.push(line);
    }
    lines
}

fn probes(
    report: &PrismReport,
    locale: DigestLocale,
    list: &dyn Fn(BTreeSet<&str>) -> String,
) -> Vec<String> {
    let t = locale.strings();
    let checks = &report.probe_freshness;
    if checks.total_planned == 0 {
        return Vec::new();
    }
    let in_state = |states: &[ProbeFreshnessState]| -> BTreeSet<&str> {
        checks
            .entries
            .iter()
            .filter(|entry| states.contains(&entry.state))
            .map(|entry| entry.probe_id.as_str())
            .collect()
    };
    let failed = in_state(&[ProbeFreshnessState::Failing]);
    let silent = in_state(&[
        ProbeFreshnessState::Stale,
        ProbeFreshnessState::Missing,
        ProbeFreshnessState::Unknown,
    ]);
    if failed.is_empty() && silent.is_empty() && checks.unknown == 0 {
        return vec![format!("• {}", t.named_probes_ok)];
    }
    let mut lines = Vec::new();
    if !failed.is_empty() {
        let failed_list = list(failed);
        lines.push(format!(
            "• {}",
            render_template(&t.named_probes_failed, &[("list", &failed_list)])
        ));
    }
    if silent.is_empty() && checks.unknown > 0 {
        let count = checks.unknown.to_string();
        lines.push(format!(
            "• {}",
            render_template(&t.named_probes_stale_count, &[("count", &count)])
        ));
    }
    if !silent.is_empty() {
        let silent_list = list(silent);
        lines.push(format!(
            "• {}",
            render_template(&t.named_probes_stale_list, &[("list", &silent_list)])
        ));
    }
    lines
}

/// A count from data that could not be read completely is never reported as exact.
fn counted(label: &str, count: u64, complete: bool, locale: DigestLocale) -> String {
    let t = locale.strings();
    let count_str = count.to_string();
    let body = match (complete, count) {
        (true, _) => render_template(
            &t.named_counted_exact,
            &[("label", label), ("count", &count_str)],
        ),
        (false, 0) => render_template(&t.named_counted_failed, &[("label", label)]),
        (false, _) => render_template(
            &t.named_counted_at_least,
            &[("label", label), ("count", &count_str)],
        ),
    };
    format!("• {body}")
}

fn errors(report: &PrismReport, locale: DigestLocale) -> Vec<String> {
    let t = locale.strings();
    let store = &report.openobserve;
    let mut lines = Vec::new();
    match store.health {
        OpenObserveHealthState::Healthy => {
            let complete = store.errors.is_empty();
            let alerts = u64::try_from(store.firing_alerts.len()).unwrap_or(u64::MAX);
            if alerts > 0 || !complete {
                lines.push(counted(&t.named_label_alerts, alerts, complete, locale));
            }
            if store.recent_error_log_hits > 0 || !complete {
                lines.push(counted(
                    &t.named_label_error_logs,
                    store.recent_error_log_hits,
                    complete,
                    locale,
                ));
            }
        }
        OpenObserveHealthState::Disabled => {}
        OpenObserveHealthState::Unhealthy | OpenObserveHealthState::Unreachable => {
            lines.push(format!("• {}", t.named_oo_unreachable));
        }
    }
    let sentry = &report.sentry;
    if sentry.enabled {
        let mut line = counted(
            &t.named_label_sentry,
            u64::try_from(sentry.unresolved_issue_count).unwrap_or(u64::MAX),
            sentry.errors.is_empty() && !sentry.rate_limited,
            locale,
        );
        if sentry.unresolved_issue_count > 0 {
            let breakdown = format_sentry_24h_breakdown(
                sentry.new_24h_issue_count,
                sentry.active_24h_issue_count,
                locale,
            );
            if let Some(stem) = line.strip_suffix('.') {
                line = format!("{stem}{breakdown}.");
            } else {
                line.push_str(&breakdown);
            }
        }
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_id_without_a_name_is_only_counted() {
        let names = BTreeMap::from([
            ("node-01".to_owned(), "primary server".to_owned()),
            ("workstation-01".to_owned(), "workstation".to_owned()),
        ]);
        let say = |ids: &[&str]| named(&ids.iter().copied().collect(), &names, DigestLocale::En);
        assert_eq!(
            say(&["node-01", "workstation-01"]),
            "primary server, workstation"
        );
        assert_eq!(say(&["node-01", "x-1", "x-2"]), "primary server and 2 more");
        assert_eq!(say(&["x-1"]), "1 unnamed");
    }

    #[test]
    fn a_number_that_was_not_read_completely_says_so() {
        assert_eq!(counted("Errors", 0, true, DigestLocale::En), "• Errors: 0.");
        assert_eq!(
            counted("Errors", 0, false, DigestLocale::En),
            "• Errors: read failed."
        );
        assert_eq!(
            counted("Errors", 5, false, DigestLocale::En),
            "• Errors: at least 5 (incomplete read)."
        );
        let ru_failed = counted("Errors", 0, false, DigestLocale::Ru);
        assert_ne!(ru_failed, "• Errors: read failed.");
    }

    #[test]
    fn named_digest_shows_utc_time_and_sentry_24h_breakdown_in_en_and_ru() {
        use crate::report::{
            OpenObserveReportSummary, PrismReport, ProbeFreshnessSummary, SentryReportSummary,
        };
        use crate::scrub::{AllowlistProjection, ScrubProfile};
        use crate::telegram::render_morning_digest;

        let report = PrismReport {
            schema: 1,
            status: ReportStatus::Degraded,
            project_id: "node-demo".to_owned(),
            environment: "prod".to_owned(),
            scrub_profile: ScrubProfile::SecretsDefault,
            active_modules: Vec::new(),
            disabled_modules: Vec::new(),
            hosts: Vec::new(),
            openobserve: OpenObserveReportSummary {
                enabled: true,
                org: "default".to_owned(),
                health: OpenObserveHealthState::Healthy,
                stream_count: 1,
                total_documents: 0,
                streams: Vec::new(),
                alert_count: 0,
                enabled_alert_count: 0,
                alerts: Vec::new(),
                dashboard_count: 0,
                dashboards: Vec::new(),
                recent_error_log_hits: 0,
                firing_alerts: Vec::new(),
                prom_metric_series_count: 0,
                errors: Vec::new(),
                digest_lines: Vec::new(),
                digest_warnings: Vec::new(),
                digest_blocks: Vec::new(),
            },
            sentry: SentryReportSummary {
                enabled: true,
                org: Some("demo-org".to_owned()),
                project: Some("demo-app".to_owned()),
                projects: Vec::new(),
                unresolved_issue_count: 4,
                new_24h_issue_count: 1,
                active_24h_issue_count: 2,
                unresolved_issues: Vec::new(),
                sampled_event_count: 0,
                correlated_incident_count: 0,
                uncorrelated_event_count: 0,
                rate_limited: false,
                errors: Vec::new(),
            },
            probe_freshness: ProbeFreshnessSummary {
                reference_time_unix_secs: Some(1_798_000_380),
                total_planned: 0,
                fresh: 0,
                failing: 0,
                stale: 0,
                missing: 0,
                sleeping: 0,
                unknown: 0,
                disabled: 0,
                entries: Vec::new(),
            },
        };
        let scrubber = Scrubber::new(ScrubProfile::SecretsDefault);
        let names = BTreeMap::from([("node-demo".to_owned(), "primary server".to_owned())]);

        let base_en = render_morning_digest(
            &report,
            "shared_infra",
            "2026-12-23",
            DigestLocale::En,
            &scrubber,
            &AllowlistProjection::technical_default(),
        );
        let named_en = with_names(base_en, &report, &names, DigestLocale::En, &scrubber);
        assert!(
            named_en
                .text
                .starts_with("<b>Morning digest (2026-12-23 04:33 UTC)</b>"),
            "{}",
            named_en.text
        );
        assert!(
            named_en
                .text
                .contains("• Unresolved application errors: 4 (24h: 1 new, 2 active)."),
            "{}",
            named_en.text
        );
        assert!(!named_en.text.contains('\u{2014}') && !named_en.text.contains('\u{2013}'));

        let base_ru = render_morning_digest(
            &report,
            "shared_infra",
            "2026-12-23",
            DigestLocale::Ru,
            &scrubber,
            &AllowlistProjection::technical_default(),
        );
        let named_ru = with_names(base_ru, &report, &names, DigestLocale::Ru, &scrubber);
        assert!(
            named_ru
                .text
                .contains(&DigestLocale::Ru.strings().named_status_degraded),
            "{}",
            named_ru.text
        );
        assert!(
            named_ru
                .text
                .contains(&DigestLocale::Ru.strings().named_label_sentry),
            "{}",
            named_ru.text
        );
        assert!(!named_ru.text.contains('\u{2014}') && !named_ru.text.contains('\u{2013}'));
    }
}
