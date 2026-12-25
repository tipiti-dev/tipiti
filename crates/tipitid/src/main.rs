//! `tipitid`: the Tipiti daemon.

mod app;
mod config_file;
mod fetch;
mod journal;
mod lists;
mod panel_tls;
#[cfg(feature = "proxy")]
mod proxy;
#[cfg(not(feature = "proxy"))]
#[path = "proxy_absent.rs"]
mod proxy;
mod services;
mod store;
#[cfg(feature = "proxy")]
mod supervisor;

use app::{App, Paths, default_paths};
use proxy::Launcher;
use std::{path::Path, process::ExitCode, sync::Arc};
use tipiti_protocol::{Config, config::Profile};

const USAGE: &str = "\
tipitid - network-wide DNS filter with a control panel

Usage: tipitid [options] [command]

Commands:
  run             Run the daemon (default)
  check           Validate the configuration file and exit
  set-password    Read a new panel password from standard input
  export-ca-key   Print the private key of the root certificate, to keep it offline
  remove-ca-key   Delete that key here; replacing the intermediate then needs it back

Options:
  --config <file>     Configuration file
  --data <directory>  Credentials, lists and logs
  --cache <directory> Another place for lists and logs, such as a RAM disk
  --panel <directory> Panel files, for builds without an embedded panel
  --proxy-data <directory>  Files of the proxy, including the CA key
  --profile <name>    First start only: minimal, standard or full
  --version           Print the version
  --help              Print this text
";

struct Arguments {
    paths: Paths,
    profile: Profile,
    command: String,
    /// Set by the supervisor for the process it starts.
    supervised: bool,
}

fn parse_arguments(mut arguments: impl Iterator<Item = String>) -> Result<Option<Arguments>, String> {
    // Builds without the proxy target small devices, so they start small.
    let profile = if cfg!(feature = "standard") { Profile::Standard } else { Profile::Minimal };
    let mut parsed = Arguments { paths: default_paths(), profile, command: String::new(), supervised: false };
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().ok_or_else(|| format!("missing value after {argument}"));
        match argument.as_str() {
            "--config" => parsed.paths.config = value()?.into(),
            "--data" => parsed.paths.data = value()?.into(),
            "--panel" => parsed.paths.panel = Some(value()?.into()),
            "--cache" => parsed.paths.cache = Some(value()?.into()),
            "--proxy-data" => parsed.paths.proxy = Some(value()?.into()),
            "--supervised" => parsed.supervised = true,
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
    make_absolute(&mut parsed.paths)?;
    Ok(Some(parsed))
}

/// The processes of the daemon work in different directories, so a relative
/// path would mean another place in each of them.
fn make_absolute(paths: &mut Paths) -> Result<(), String> {
    let Paths { config, data, panel, proxy, cache } = paths;
    for path in
        [Some(config), Some(data), panel.as_mut(), proxy.as_mut(), cache.as_mut()].into_iter().flatten()
    {
        *path = std::path::absolute(&*path)
            .map_err(|e| format!("invalid path: {path:?} | expected: a file or directory ({e})"))?;
    }
    Ok(())
}

fn main() -> ExitCode {
    let result = match parse_arguments(std::env::args().skip(1)) {
        Ok(None) => return ExitCode::SUCCESS,
        Ok(Some(arguments)) => match arguments.command.as_str() {
            "" | "run" => run(arguments),
            "check" => check(&arguments.paths.config),
            "set-password" => set_password(&arguments.paths.data),
            #[cfg(feature = "proxy")]
            "proxy" => proxy::run_process(),
            #[cfg(feature = "proxy")]
            "export-ca-key" => root_key(&arguments.paths).and_then(|path| {
                let key = std::fs::read_to_string(&path);
                key.map(|key| print!("{key}")).map_err(|e| format!("cannot read {}: {e}", path.display()))
            }),
            #[cfg(feature = "proxy")]
            "remove-ca-key" => root_key(&arguments.paths).and_then(|path| {
                std::fs::remove_file(&path).map_err(|e| format!("cannot delete {}: {e}", path.display()))?;
                println!(
                    "Deleted {}. Keep your copy: a new intermediate certificate needs it.",
                    path.display()
                );
                Ok(())
            }),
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

/// Continues as user `tipiti` when started as root and the user exists, so
/// that no file ends up out of the daemon's reach.
fn leave_root(paths: &[&Path], config: Option<&Path>) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if tipiti_platform::privileges::is_root()
        && let Some(user) = tipiti_platform::privileges::user("tipiti")
    {
        use tipiti_platform::privileges::{become_user, give_config, give_directory};
        let prepared = paths
            .iter()
            .try_for_each(|path| give_directory(path, user))
            .and_then(|()| config.map_or(Ok(()), |file| give_config(file, user)))
            .and_then(|()| become_user(user, true));
        prepared.map_err(|e| format!("cannot continue as user tipiti: {e}"))?;
    }
    let _ = (paths, config);
    Ok(())
}

fn set_password(data: &Path) -> Result<(), String> {
    leave_root(&[data], None)?;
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
    // One is enough for a household, because slow work has threads of its own.
    configured.max(1).into()
}

/// With one worker, the calling thread does all the work. Otherwise it would
/// only wait, and still take turns with the worker at watching the sockets.
fn runtime(workers: usize) -> std::io::Result<tokio::runtime::Runtime> {
    let mut builder = if workers == 1 {
        tokio::runtime::Builder::new_current_thread()
    } else {
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder.worker_threads(workers);
        builder
    };
    builder
        // Blocking work is rare: list compilation, password checks, log reads.
        .max_blocking_threads(4)
        .thread_keep_alive(std::time::Duration::from_secs(5))
        .enable_all()
        .build()
}

fn run(arguments: Arguments) -> Result<(), String> {
    tipiti_platform::activity::raise_descriptor_limit();
    tipiti_platform::memory::share_heaps();
    tipiti_platform::privileges::name_process(c"tipitid");
    #[cfg(all(feature = "proxy", target_os = "linux"))]
    if !arguments.supervised && supervisor::should_supervise() {
        let forwarded: Vec<String> = std::env::args().skip(1).collect();
        return supervisor::run(&arguments.paths, &forwarded);
    }
    // Without a proxy there is nothing to supervise.
    #[cfg(not(feature = "proxy"))]
    leave_root(&[&arguments.paths.data, arguments.paths.cache()], Some(&arguments.paths.config))?;
    let runtime =
        runtime(workers(&arguments.paths.config)).map_err(|e| format!("cannot start the runtime: {e}"))?;
    runtime.block_on(async {
        let launcher = launcher(&arguments).await?;
        let app = App::start(arguments.paths, Config::for_profile(arguments.profile), launcher).await?;
        app.spawn_background();
        announce(&app);
        wait_for_shutdown(&app).await;
        app.shutdown();
        Ok(())
    })
}

/// The root key of the CA, wherever this installation keeps it.
#[cfg(feature = "proxy")]
fn root_key(paths: &Paths) -> Result<std::path::PathBuf, String> {
    let candidates = [true, false].map(|is_isolated| paths.proxy(is_isolated).join("root-key.pem"));
    let found = candidates.iter().find(|path| path.is_file());
    found.cloned().ok_or_else(|| {
        format!(
            "there is no root key at {} | expected: a CA, and permission to read it",
            candidates[0].display()
        )
    })
}

async fn launcher(arguments: &Arguments) -> Result<Launcher, String> {
    #[cfg(all(feature = "proxy", target_os = "linux"))]
    if arguments.supervised {
        return Launcher::supervised().await;
    }
    Ok(Launcher::direct(arguments.paths.proxy(false)))
}

/// An address that a person can open. Nobody can open a wildcard address.
fn reachable(address: &str) -> String {
    match address.parse::<std::net::SocketAddr>() {
        Ok(address) if address.ip().is_unspecified() => format!("<this server>:{}", address.port()),
        _ => address.to_owned(),
    }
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
        let address = reachable(panel.map_or("0.0.0.0:8053", |l| l.address.as_str()));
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
    fn relative_paths_become_absolute() {
        let options = ["--config", "--data", "--panel", "--cache", "--proxy-data"];
        let arguments: Vec<_> = options.iter().flat_map(|option| [*option, "some/place"]).collect();
        let paths = parse(&arguments).unwrap().unwrap().paths;
        let expected = std::env::current_dir().unwrap().join("some").join("place");
        for path in [Some(paths.config), Some(paths.data), paths.panel, paths.cache, paths.proxy] {
            assert_eq!(path.as_ref(), Some(&expected));
        }
        let error = parse(&["--data", ""]).err().unwrap();
        assert!(error.contains("invalid path: \"\""), "{error}");
    }

    #[test]
    fn the_configuration_can_ask_for_more_than_one_worker() {
        let path = std::env::temp_dir().join(format!("tipiti-workers-{}.toml", std::process::id()));
        for (text, expected) in [("", 1), ("[server]\nworkers = 0", 1), ("[server]\nworkers = 3", 3)] {
            std::fs::write(&path, text).unwrap();
            assert_eq!(workers(&path), expected, "{text:?}");
        }
        std::fs::remove_file(&path).unwrap();
        assert_eq!(workers(&path), 1, "without a configuration file");
    }

    #[test]
    fn one_worker_needs_no_thread_of_its_own() {
        use tokio::runtime::RuntimeFlavor::{CurrentThread, MultiThread};
        for (workers, flavor) in [(1, CurrentThread), (2, MultiThread), (3, MultiThread)] {
            let runtime = runtime(workers).unwrap();
            assert_eq!(runtime.handle().runtime_flavor(), flavor, "{workers} workers");
            assert_eq!(runtime.metrics().num_workers(), workers);
            // Sockets, timers and blocking work are there with every number.
            let works = runtime.block_on(async {
                let _socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                tokio::task::spawn_blocking(|| true).await.unwrap()
            });
            assert!(works, "{workers} workers");
        }
    }

    #[test]
    fn setup_address_can_be_opened() {
        for (address, expected) in [
            ("0.0.0.0:8053", "<this server>:8053"),
            ("[::]:9000", "<this server>:9000"),
            ("192.168.1.2:8053", "192.168.1.2:8053"),
        ] {
            assert_eq!(reachable(address), expected);
        }
    }

    #[test]
    fn arguments() {
        let parsed = parse(&["check", "--config", "a.toml", "--profile", "full"]).unwrap().unwrap();
        assert_eq!((parsed.command.as_str(), parsed.profile), ("check", Profile::Full));
        assert_eq!(parsed.paths.config, std::path::absolute("a.toml").unwrap());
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
