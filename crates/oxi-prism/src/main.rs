use std::process::ExitCode;

fn main() -> ExitCode {
    match oxi_prism::cli::run() {
        Ok(code) => code,
        Err(err) => {
            eprintln!("error: {err:#}");
            ExitCode::FAILURE
        }
    }
}
