use std::path::Path;
use std::process::ExitCode;

use anyhow::{Result, anyhow, bail};
use oxi_prism_adapters::telegram::run_digest_with_env_async;
use oxi_prism_adapters::telemetry_bridge::offline_telemetry_config;
use oxi_prism_core::scrub::Scrubber;
use oxi_prism_core::telegram::TelegramDeliveryState;

use crate::cli::load_inputs;
use crate::runtime;

pub struct DigestCliArgs<'a> {
    pub config_path: &'a Path,
    pub inventory_path: Option<&'a Path>,
    pub preview: bool,
    pub send: bool,
    pub now_unix_secs: Option<u64>,
    pub as_json: bool,
}

pub fn run_digest_command(args: DigestCliArgs<'_>) -> Result<ExitCode> {
    if args.preview && args.send {
        bail!("--preview and --send are mutually exclusive");
    }
    let (config, inventory) = load_inputs(args.config_path, args.inventory_path)?;
    let scrubber = config
        .scrubber()
        .unwrap_or_else(|_| Scrubber::new(config.scrub.profile));
    let _telemetry =
        oxi_prism_adapters::telemetry::init(&offline_telemetry_config("oxi-prism", &config.scrub));

    // `--preview` and `--json` (without `--send`) are strictly side-effect-free!
    let do_send = args.send && !args.preview;

    let outcome = runtime::try_block_on(run_digest_with_env_async(
        &config,
        inventory.as_ref(),
        do_send,
        args.now_unix_secs,
        |k| std::env::var(k).ok(),
    ))?
    .map_err(|err| anyhow!("{}", scrubber.scrub_text(&err.to_string())))?;

    if args.as_json {
        println!("{}", serde_json::to_string_pretty(&outcome)?);
    } else if !do_send {
        println!("{}", outcome.digest.text);
    } else {
        println!(
            "action={} mode={} sent={} deduplicated={} state={:?} message_id={:?} chars={}",
            outcome.action,
            outcome.mode,
            outcome.sent,
            outcome.deduplicated,
            outcome.state,
            outcome.telegram_message_id,
            outcome.digest.char_count
        );
    }

    // Nobody knows whether this message arrived, and it is not sent again by itself.
    if do_send && outcome.state == Some(TelegramDeliveryState::Uncertain) {
        eprintln!(
            "digest delivery is uncertain: {}",
            outcome.detail.as_deref().unwrap_or("no reason")
        );
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}
