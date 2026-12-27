#![forbid(unsafe_code)]

pub mod alert_bridge;
pub mod config;
pub mod correlation;
pub mod dashboard;
pub mod deploy_watch;
pub mod doctor;
pub mod hash;
pub mod inventory;
pub mod modules;
pub mod openobserve;
pub mod ports;
pub mod probe;
pub mod report;
pub mod scrub;
pub mod secrets;
pub mod sentry_read;
pub mod sentry_sink;
pub mod signal_schema;
pub mod strict_json;
pub mod telegram;
pub mod telegram_names;

use thiserror::Error;

pub const PRISM_CONFIG_SCHEMA_VERSION: u32 = 1;
pub const INVENTORY_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum PrismError {
    #[error(transparent)]
    AlertBridge(#[from] alert_bridge::AlertBridgeError),
    #[error(transparent)]
    Config(#[from] config::ConfigError),
    #[error(transparent)]
    Correlation(#[from] correlation::CorrelationError),
    #[error(transparent)]
    DeployWatch(#[from] deploy_watch::DeployWatchError),
    #[error(transparent)]
    Inventory(#[from] inventory::InventoryError),
    #[error(transparent)]
    ModuleGraph(#[from] modules::ModuleGraphError),
    #[error(transparent)]
    OpenObserve(#[from] openobserve::OpenObserveError),
    #[error(transparent)]
    ProbePlan(#[from] probe::ProbePlanError),
    #[error(transparent)]
    Scrub(#[from] scrub::ScrubError),
    #[error(transparent)]
    Secret(#[from] secrets::SecretError),
    #[error(transparent)]
    SentryRead(#[from] sentry_read::SentryReadError),
    #[error(transparent)]
    SentrySink(#[from] sentry_sink::SentrySinkError),
    #[error(transparent)]
    SignalSchema(#[from] signal_schema::SignalSchemaError),
    #[error(transparent)]
    StrictJson(#[from] strict_json::StrictJsonError),
    #[error(transparent)]
    Telegram(#[from] telegram::TelegramError),
}
