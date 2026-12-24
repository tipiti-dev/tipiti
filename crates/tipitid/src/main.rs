//! `tipitid`: the Tipiti daemon.

mod app;
mod config_file;
mod fetch;
mod journal;
mod lists;
mod panel_tls;
mod services;

use app::{App, Paths, default_paths};
use std::{path::Path, process::ExitCode, sync::Arc};
use tipiti_protocol::{Config, config::Profile};

const USAGE: &str = "\
tipitid - network-wide DNS filter with a control panel

Usage: tipitid [options] [command]

Commands:
  run             Run the daemon (default)
  check           Validate the configuration file and exit
  set-password    Read a new panel password from standard input

Options:
  --config <file>     Configuration file
  --data <directory>  Lists, logs and credentials
  --panel <directory> Panel files, for builds without an embedded panel
  --profile <name>    First start only: minimal, standard or full
  --version           Print the version
  --help              Print this text
";

struct Arguments {
    paths: Paths,
    profile: Profile,
    command: String,
}

fn parse_arguments(mut arguments: impl Iterator<Item = String>) -> Result<Option<Arguments>, String> {
    // Builds without the proxy target small devices, so they start small.
    let profile = if cfg!(feature = "standard") { Profile::Standard } else { Profile::Minimal };
    let mut parsed = Arguments { paths: default_paths(), profile, command: String::new() };
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().ok_or_else(|| format!("missing value after {argument}"));
        match argument.as_str() {
            "--config" => parsed.paths.config = value()?.into(),
            "--data" => parsed.paths.data = value()?.into(),
            "--panel" => parsed.paths.panel = Some(value()?.into()),
            "--profile" => {
                parsed.profile = match value()?.as_str() {
                    "minimal" => Profile::Minimal,
                    "standard" => Profile::Standard,
                    "full" => Profile::Full,
                    other => {
                        return Err(format!(
                            "invalid profile: {other:?} | expected: minimal, standard or full"
                        ));
                    }
                }
            }
            "--help" | "-h" => {
                print!("{USAGE}");
                return Ok(None);
            }
            "--version" | "-V" => {
                println!("tipitid {}", env!("CARGO_PKG_VERSION"));
                return Ok(None);
            }
            command if parsed.command.is_empty() && !command.starts_with('-') => {
                parsed.command = command.into()
            }
            other => return Err(format!("unexpected argument: {other:?}; see tipitid --help")),
        }
    }
    Ok(Some(parsed))
}

fn main() -> ExitCode {
    let result = match parse_arguments(std::env::args().skip(1)) {
        Ok(None) => return ExitCode::SUCCESS,
        Ok(Some(arguments)) => match arguments.command.as_str() {
            "" | "run" => run(arguments),
            "check" => check(&arguments.paths.config),
            "set-password" => set_password(&arguments.paths.data),
            other => Err(format!("unknown command: {other:?}; see tipitid --help")),
        },
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("tipitid: {error}");
            ExitCode::FAILURE
        }
    }
}

fn check(path: &Path) -> Result<(), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    config_file::parse(&text).map_err(|e| format!("{}:\n{e}", path.display()))?;
    println!("{} is valid", path.display());
    Ok(())
}

fn set_password(data: &Path) -> Result<(), String> {
    let mut password = String::new();
    std::io::stdin().read_line(&mut password).map_err(|e| e.to_string())?;
    tipiti_platform::files::create_private_directory(data).map_err(|e| e.to_string())?;
    let auth = tipiti_api::Auth::open(data.join("auth.json")).map_err(|e| e.to_string())?;
    auth.set_password(password.trim_end_matches(['\r', '\n'])).map_err(|error| match error {
        tipiti_api::auth::AuthError::Weak => "invalid password | expected: 8 to 1024 characters".to_owned(),
        other => format!("{other:?}"),
    })?;
    println!("Password changed. Restart tipitid if it is running.");
    Ok(())
}

fn workers(config: &Path) -> usize {
    let configured = std::fs::read_to_string(config)
        .ok()
        .and_then(|text| toml::from_str::<Config>(&text).ok())
        .map_or(0, |c| c.server.workers);
    match configured {
        0 => std::thread::available_parallelism().map_or(1, |n| n.get().min(2)),
        n => n.into(),
    }
}

fn run(arguments: Arguments) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers(&arguments.paths.config))
        // Blocking work is rare: list compilation, password checks, log reads.
        .max_blocking_threads(4)
        .thread_keep_alive(std::time::Duration::from_secs(5))
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    runtime.block_on(async {
        let app = App::start(arguments.paths, Config::for_profile(arguments.profile)).await?;
        app.spawn_background();
        announce(&app);
        wait_for_shutdown(&app).await;
        app.shutdown();
        Ok(())
    })
}

fn announce(app: &App) {
    use tipiti_api::Backend;
    let status = app.status();
    for listener in &status.listeners {
        match &listener.error {
            None => eprintln!("tipitid: {} listening on {}", listener.service, listener.address),
            Some(error) => {
                eprintln!("tipitid: {} cannot listen on {}: {error}", listener.service, listener.address)
            }
        }
    }
    if let Some(token) = app.auth.setup_token() {
        let panel = status.listeners.iter().find(|l| l.service == "Panel" && l.error.is_none());
        let address = panel.map_or("<server>:8053", |l| l.address.as_str());
        eprintln!("tipitid: finish the setup at https://{address}/#setup={token}");
        eprintln!("tipitid: setup token: {token}");
    }
}

#[cfg(unix)]
async fn wait_for_shutdown(app: &Arc<App>) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut interrupt), Ok(mut terminate), Ok(mut hangup)) =
        (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), signal(SignalKind::hangup()))
    else {
        return std::future::pending().await;
    };
    loop {
        tokio::select! {
            _ = interrupt.recv() => return,
            _ = terminate.recv() => return,
            _ = hangup.recv() => match app.reload().await {
                Ok(_) => eprintln!("tipitid: configuration reloaded"),
                Err(error) => eprintln!("tipitid: configuration not reloaded: {}", error.body.error),
            },
        }
    }
}

#[cfg(not(unix))]
async fn wait_for_shutdown(_: &Arc<App>) {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Option<Arguments>, String> {
        parse_arguments(arguments.iter().map(ToString::to_string))
    }

    #[test]
    fn arguments() {
        let parsed = parse(&["check", "--config", "a.toml", "--profile", "full"]).unwrap().unwrap();
        assert_eq!((parsed.command.as_str(), parsed.profile), ("check", Profile::Full));
        assert_eq!(parsed.paths.config, Path::new("a.toml"));
        for (bad, expected) in [
            (&["--config"][..], "missing value after --config"),
            (&["--profile", "huge"], "invalid profile: \"huge\""),
            (&["--nope"], "unexpected argument: \"--nope\""),
            (&["run", "again"], "unexpected argument: \"again\""),
        ] {
            let error = parse(bad).err().unwrap();
            assert!(error.contains(expected), "{error}");
        }
    }
}
