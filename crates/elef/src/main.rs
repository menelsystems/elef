//! Elef: kube-native `PostgreSQL` connection pooler. Thin wrapper over
//! [`elef::run`]: parses config, wires up logging, maps signals onto the
//! shutdown/drain sequence documented in `docs/DESIGN.md` § Lifecycle.

use std::process::ExitCode;

use elef_core::config::{Config, LogFormat};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;

#[tokio::main]
#[allow(
    clippy::print_stderr,
    reason = "startup errors surface before tracing is initialized"
)]
async fn main() -> ExitCode {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            eprintln!("elef: configuration error:\n{err}");
            return ExitCode::FAILURE;
        }
    };

    init_tracing(config.log.format);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let Ok(mut sigterm) = signal(SignalKind::terminate()) else {
        eprintln!("elef: failed to install SIGTERM handler");
        return ExitCode::FAILURE;
    };
    let Ok(mut sigint) = signal(SignalKind::interrupt()) else {
        eprintln!("elef: failed to install SIGINT handler");
        return ExitCode::FAILURE;
    };
    let Ok(mut sigquit) = signal(SignalKind::quit()) else {
        eprintln!("elef: failed to install SIGQUIT handler");
        return ExitCode::FAILURE;
    };

    let run_fut = elef::run(config, shutdown_rx);
    tokio::pin!(run_fut);

    let mut draining = false;
    loop {
        tokio::select! {
            result = &mut run_fut => {
                return match result {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(err) => {
                        eprintln!("elef: fatal error: {err}");
                        ExitCode::FAILURE
                    }
                };
            }
            _ = sigterm.recv() => {
                if draining || shutdown_tx.send(true).is_err() {
                    // Second SIGTERM (or nobody's listening anymore): immediate exit.
                    return ExitCode::from(130);
                }
                draining = true;
            }
            _ = sigint.recv() => {
                if draining || shutdown_tx.send(true).is_err() {
                    return ExitCode::from(130);
                }
                draining = true;
            }
            _ = sigquit.recv() => {
                // SIGQUIT: immediate, no drain.
                return ExitCode::from(131);
            }
        }
    }
}

fn init_tracing(format: LogFormat) {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    match format {
        LogFormat::Text => {
            tracing_subscriber::fmt().with_env_filter(filter).init();
        }
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .json()
                .with_env_filter(filter)
                .init();
        }
    }
}
