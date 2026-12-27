use std::future::Future;
use std::sync::OnceLock;

use anyhow::{Result, anyhow};
use tokio::runtime::Runtime;

fn try_shared_runtime() -> Result<&'static Runtime> {
    static RT: OnceLock<std::result::Result<Runtime, String>> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .thread_name("oxi-prism-async")
            .build()
            .map_err(|err| format!("failed to build Tokio runtime for oxi-prism: {err}"))
    })
    .as_ref()
    .map_err(|err| anyhow!("{err}"))
}

pub fn try_block_on<F: Future>(future: F) -> Result<F::Output> {
    Ok(try_shared_runtime()?.block_on(future))
}

pub fn try_spawn<F>(future: F) -> Result<tokio::task::JoinHandle<F::Output>>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    Ok(try_shared_runtime()?.spawn(future))
}
