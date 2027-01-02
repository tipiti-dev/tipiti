//! `ampulexd`: the Ampulex daemon.

mod app;
mod authorities;
#[cfg(feature = "backup")]
mod backup;
#[cfg(any(feature = "backup", feature = "proxy"))]
mod ca_place;
mod certificate;
mod config_file;
mod fetch;
mod journal;
mod lists;
mod log_export;
mod metrics;
mod names;
mod pair;
#[cfg(feature = "proxy")]
mod proxy;
#[cfg(not(feature = "proxy"))]
#[path = "proxy_absent.rs"]
mod proxy;
mod schedules;
mod services;
mod store;
#[cfg(feature = "proxy")]
mod supervisor;

use ampulex_protocol::{
    Config,
    config::{Profile, TlsMode},
    paths::DNS_ADDRESS,
};
use app::{App, Paths, default_paths};
use proxy::Launcher;
use std::{
    io::Write,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    path::Path,
    process::ExitCode,
    sync::Arc,
    time::Duration,
};

const USAGE: &str = "\
ampulexd - network-wide DNS filter with a control panel

Usage: ampulexd [options] [command]

Commands:
  run             Run the daemon (default)
  check           Validate the configuration file and exit
  health          Exit successfully if the running daemon answers DNS
  set-password    Read a new panel password from standard input
  backup <file>   Write a file with everything to keep, also while ampulexd runs
  restore <file>  Put back what is in such a file, while ampulexd is stopped
  export-ca-key   Print the private key of the root certificate, to keep it offline
  remove-ca-key   Delete that key here; replacing the intermediate then needs it back

Options:
  --config <file>     Configuration file
  --data <directory>  Credentials, lists and logs
  --cache <directory> Another place for lists and logs, such as a RAM disk
  --panel <directory> Panel files, for builds without an embedded panel
  --proxy-data <directory>  Files of the proxy, including the CA key
  --with-log          For backup: also the query log on the disk
  --profile <name>    First start only: minimal, standard or full
  --version           Print the version
  --help              Print this text
";

struct Arguments {
    paths: Paths,
    profile: Profile,
    command: String,
    /// The file of `backup` and `restore`.
    file: Option<std::path::PathBuf>,
    with_log: bool,
    /// Set by the supervisor for the process it starts.
    supervised: bool,
}

fn parse_arguments(mut arguments: impl Iterator<Item = String>) -> Result<Option<Arguments>, String> {
    // Builds without the proxy target small devices, so they start small.
    let profile = if cfg!(feature = "standard") { Profile::Standard } else { Profile::Minimal };
    let mut parsed = Arguments {
        paths: default_paths(),
        profile,
        command: String::new(),
        file: None,
        with_log: false,
        supervised: false,
    };
    while let Some(argument) = arguments.next() {
        let mut value = || arguments.next().ok_or_else(|| format!("missing value after {argument}"));
        match argument.as_str() {
            "--config" => parsed.paths.config = value()?.into(),
            "--data" => parsed.paths.data = value()?.into(),
            "--panel" => parsed.paths.panel = Some(value()?.into()),
            "--cache" => parsed.paths.cache = Some(value()?.into()),
            "--proxy-data" => parsed.paths.proxy = Some(value()?.into()),
            "--supervised" => parsed.supervised = true,
            "--with-log" => parsed.with_log = true,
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
                print(USAGE)?;
                return Ok(None);
            }
            "--version" | "-V" => {
                print(concat!("ampulexd ", env!("CARGO_PKG_VERSION"), "\n"))?;
                return Ok(None);
            }
            command if parsed.command.is_empty() && !command.starts_with('-') => {
                parsed.command = command.into()
            }
            file if parsed.file.is_none() && takes_file(&parsed.command) && !file.starts_with('-') => {
                parsed.file = Some(file.into())
            }
            other => return Err(format!("unexpected argument: {other:?}; see ampulexd --help")),
        }
    }
    if takes_file(&parsed.command) && parsed.file.is_none() {
        return Err(format!("missing file | expected: ampulexd {} <file>", parsed.command));
    }
    if parsed.with_log && parsed.command != "backup" {
        return Err("unexpected argument: \"--with-log\" | expected: with the command backup".into());
    }
    make_absolute(&mut parsed.paths)?;
    Ok(Some(parsed))
}

fn takes_file(command: &str) -> bool {
    matches!(command, "backup" | "restore")
}

fn print(text: &str) -> Result<(), String> {
    write_output(&mut std::io::stdout().lock(), text)
}

/// A reader that stops early, as in `| head`, is no failure.
fn write_output(out: &mut impl Write, text: &str) -> Result<(), String> {
    match out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        Err(error) if error.kind() != std::io::ErrorKind::BrokenPipe => {
            Err(format!("cannot write the output: {error}"))
        }
        _ => Ok(()),
    }
}

/// The processes of the daemon work in different directories, so a relative
/// path would mean another place in each of them.
fn make_absolute(paths: &mut Paths) -> Result<(), String> {
    let Paths { config, data, panel, proxy, cache } = paths;
    for path in
        [Some(config), Some(data), panel.as_mut(), proxy.as_mut(), cache.as_mut()].into_iter().flatten()
    {
        let absolute = std::path::absolute(&*path)
            .map_err(|e| format!("invalid path: {path:?} | expected: a file or directory ({e})"))?;
        // Without the slash that completion puts at the end. It would lead
        // through a link, and the directory of the CA into that of the data.
        *path = absolute.components().collect();
    }
    Ok(())
}

fn main() -> ExitCode {
    let result = match parse_arguments(std::env::args().skip(1)) {
        Ok(None) => return ExitCode::SUCCESS,
        Ok(Some(arguments)) => match arguments.command.as_str() {
            "" | "run" => run(arguments),
            "check" => check(&arguments.paths.config),
            "health" => health(&arguments.paths.data),
            "set-password" => set_password(&arguments.paths.data),
            command @ ("backup" | "restore") => {
                let file = arguments.file.as_deref().unwrap_or(Path::new(""));
                back_up_or_restore(command, &arguments.paths, file, arguments.with_log)
            }
            #[cfg(windows)]
            "service" => run_service(arguments),
            #[cfg(feature = "proxy")]
            "proxy" => proxy::run_process(),
            #[cfg(feature = "proxy")]
            "export-ca-key" => root_key(&arguments.paths).and_then(|path| {
                let key = std::fs::read_to_string(&path);
                key.map_err(|e| format!("cannot read {}: {e}", path.display())).and_then(|key| print(&key))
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
            other => Err(format!("unknown command: {other:?}; see ampulexd --help")),
        },
        Err(error) => Err(error),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("ampulexd: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(feature = "backup")]
fn back_up_or_restore(command: &str, paths: &Paths, file: &Path, with_log: bool) -> Result<(), String> {
    let report = if command == "backup" {
        backup::create(paths, file, with_log)
    } else {
        backup::restore(paths, file)
    };
    print(&report?)
}

#[cfg(not(feature = "backup"))]
fn back_up_or_restore(command: &str, _: &Paths, _: &Path, _: bool) -> Result<(), String> {
    Err(format!(
        "this build has no command {command:?} | expected: a full build. On OpenWrt, \"Back up and move\" in \
         docs/configuration.md has the commands that copy /etc/ampulex"
    ))
}

fn check(path: &Path) -> Result<(), String> {
    load(path)?;
    println!("{} is valid", path.display());
    Ok(())
}

fn load(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    config_file::parse(&text).map_err(|e| format!("{}:\n{e}", path.display()))
}

/// For the health check of a container. The panel may be off and the image has
/// no shell, so this asks the DNS port, where the running daemon says it is:
/// the configuration file may have changed since it was loaded.
fn health(data: &Path) -> Result<(), String> {
    let path = data.join(DNS_ADDRESS);
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("cannot read {}: {e}. Is ampulexd running?", path.display()))?;
    let server = text
        .parse()
        .map_err(|_| format!("invalid {}: {text:?} | expected: an address and port", path.display()))?;
    ask_dns(server, Duration::from_secs(3))
}

/// Where to reach a listener from this machine: loopback where it listens there.
fn local_target(listening: &[SocketAddr]) -> Option<SocketAddr> {
    let address =
        *listening.iter().min_by_key(|a| (!a.ip().is_loopback(), !a.ip().is_unspecified(), a.is_ipv6()))?;
    Some(match address {
        SocketAddr::V4(v4) if v4.ip().is_unspecified() => (Ipv4Addr::LOCALHOST, v4.port()).into(),
        SocketAddr::V6(v6) if v6.ip().is_unspecified() => (Ipv6Addr::LOCALHOST, v6.port()).into(),
        other => other,
    })
}

/// Asks in a class other than the Internet. The daemon refuses that before it
/// logs or counts anything, so that a check every half minute does not show up
/// as a client. A refusal is as good a sign of life as an answer.
fn ask_dns(server: SocketAddr, patience: Duration) -> Result<(), String> {
    use ampulex_dns::wire::{Query, is_response, qtype};
    let failed = |e: std::io::Error| format!("no DNS answer from {server}: {e}");
    let socket = UdpSocket::bind(ampulex_platform::udp::any_port(server)).map_err(failed)?;
    socket.connect(server).map_err(failed)?;
    socket.set_read_timeout(Some(patience)).map_err(failed)?;
    let id = std::process::id() as u16;
    let name = "localhost".parse().map_err(|e| format!("invalid name: {e:?}"))?;
    let chaos = Query { qclass: 3, ..Query::new(name, qtype::A) };
    socket.send(&chaos.encode(id, false)).map_err(failed)?;
    let mut answer = [0; 512];
    let length = socket.recv(&mut answer).map_err(failed)?;
    let answer = &answer[..length];
    if answer.starts_with(&id.to_be_bytes()) && is_response(answer) {
        return Ok(());
    }
    Err(format!("invalid answer from {server}: {answer:02x?} | expected: a reply to query {id:#06x}"))
}

/// Continues as user `ampulex` when started as root and the user exists, so
/// that no file ends up out of the daemon's reach.
fn leave_root(paths: &[&Path], config: Option<&Path>) -> Result<(), String> {
    #[cfg(target_os = "linux")]
    if ampulex_platform::privileges::is_root()
        && let Some(user) = ampulex_platform::privileges::user("ampulex")
    {
        use ampulex_platform::privileges::{become_user, give_config, give_directory};
        let prepared = paths
            .iter()
            .try_for_each(|path| give_directory(path, user))
            .and_then(|()| config.map_or(Ok(()), |file| give_config(file, user)))
            .and_then(|()| become_user(user, true));
        prepared.map_err(|e| format!("cannot continue as user ampulex: {e}"))?;
    }
    let _ = (paths, config);
    Ok(())
}

fn set_password(data: &Path) -> Result<(), String> {
    leave_root(&[data], None)?;
    let mut password = String::new();
    std::io::stdin().read_line(&mut password).map_err(|e| e.to_string())?;
    // The daemon may run as another account and has made an existing one private.
    if !data.is_dir() {
        ampulex_platform::files::create_private_directory(data).map_err(|e| e.to_string())?;
    }
    let auth = ampulex_api::Auth::open(data.join("auth.json")).map_err(|e| e.to_string())?;
    auth.set_password(password.trim_end_matches(['\r', '\n'])).map_err(|error| error.to_string())?;
    println!("Password changed. Restart ampulexd if it is running.");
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
    // A reload that comes before anyone listens would end the process. The
    // configuration is not read by then, so nothing is lost. Children inherit
    // this, so that the supervisor can pass a reload on to a core that starts.
    #[cfg(unix)]
    ampulex_platform::privileges::ignore_reload_signal();
    ampulex_platform::activity::raise_descriptor_limit();
    ampulex_platform::memory::share_heaps();
    ampulex_platform::privileges::name_process(c"ampulexd");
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
    block_on_and_leave(runtime, SHUTDOWN_GRACE, async {
        // From here on, a reload waits until the start is over. SIGTERM and
        // SIGINT still end a slow start at once.
        let reloads = listen_for_reloads();
        let launcher = launcher(&arguments).await?;
        let app = App::start(arguments.paths, Config::for_profile(arguments.profile), launcher).await?;
        app.spawn_background();
        announce(&app);
        #[cfg(windows)]
        ampulex_platform::service::started();
        wait_for_shutdown(&app, reloads).await;
        app.shutdown();
        Ok(())
    })
}

/// Runs as a service of Windows, see `packaging/windows/install.ps1`. Nobody
/// sees what a service prints, so that goes to a file next to its data.
#[cfg(windows)]
fn run_service(arguments: Arguments) -> Result<(), String> {
    ampulex_platform::service::run(move || {
        let data = &arguments.paths.data;
        ampulex_platform::files::create_private_directory(data)
            .and_then(|()| ampulex_platform::files::print_to(&data.join(MESSAGES_FILE)))
            .map_err(|e| format!("cannot write to {}: {e}", data.display()))?;
        run(arguments)
    })
    .map_err(|e| format!("cannot run as a service: {e} | expected: a start by the service manager"))
}

/// What the service prints, in the data directory.
#[cfg(windows)]
const MESSAGES_FILE: &str = "messages.log";

/// How long work on other threads, such as compiling lists, gets to end after a
/// signal. Service managers kill a process that stays longer.
const SHUTDOWN_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// Runs `work`, and returns without waiting long for blocking work that is left.
fn block_on_and_leave<T>(
    runtime: tokio::runtime::Runtime,
    grace: std::time::Duration,
    work: impl Future<Output = T>,
) -> T {
    let result = runtime.block_on(work);
    runtime.shutdown_timeout(grace);
    result
}

/// What to print after the reload that a signal asked for.
#[cfg(unix)]
fn reload_report(result: ampulex_api::ApiResult<ampulex_protocol::api::Applied>) -> Vec<String> {
    match result {
        Ok(applied) => std::iter::once("configuration reloaded".to_owned()).chain(applied.warnings).collect(),
        Err(error) => vec![format!("configuration not reloaded: {}", error.body.error)],
    }
}

/// The root key of the CA that this installation uses.
#[cfg(feature = "proxy")]
fn root_key(paths: &Paths) -> Result<std::path::PathBuf, String> {
    let directory = ca_place::ca_directory(paths)?.unwrap_or_else(|| paths.proxy(true));
    let key = directory.join(ampulex_proxy::ROOT_KEY);
    if key.is_file() {
        return Ok(key);
    }
    Err(format!("there is no root key at {} | expected: a CA, and permission to read it", key.display()))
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

/// Where to finish the setup: from another device if one can reach the panel,
/// because a server often has no browser.
fn setup_address<'a>(panels: impl Iterator<Item = &'a str> + Clone) -> String {
    let is_local =
        |address: &str| address.parse::<std::net::SocketAddr>().is_ok_and(|a| a.ip().is_loopback());
    let address = panels.clone().find(|address| !is_local(address)).or_else(|| panels.clone().next());
    reachable(address.unwrap_or("0.0.0.0:8053"))
}

fn setup_link(tls: TlsMode, address: &str, token: &str) -> String {
    let scheme = if tls == TlsMode::Off { "http" } else { "https" };
    format!("{scheme}://{address}/#setup={token}")
}

fn announce(app: &App) {
    use ampulex_api::Backend;
    let status = app.status();
    for listener in &status.listeners {
        match &listener.error {
            None => eprintln!("ampulexd: {} listening on {}", listener.service, listener.address),
            Some(error) => {
                eprintln!("ampulexd: {} cannot listen on {}: {error}", listener.service, listener.address)
            }
        }
    }
    if let Some(token) = app.auth.setup_token() {
        let panels = status.listeners.iter().filter(|l| l.service == "Panel" && l.error.is_none());
        let address = setup_address(panels.map(|l| l.address.as_str()));
        let link = setup_link(app.settings().panel.tls, &address, &token);
        eprintln!("ampulexd: finish the setup at {link}");
        eprintln!("ampulexd: setup token: {token}");
    }
}

/// The requests to reload, kept from the moment this is made.
#[cfg(unix)]
type Reloads = std::io::Result<tokio::signal::unix::Signal>;

#[cfg(unix)]
fn listen_for_reloads() -> Reloads {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
}

#[cfg(unix)]
async fn wait_for_shutdown(app: &Arc<App>, reloads: Reloads) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut interrupt), Ok(mut terminate), Ok(mut hangup)) =
        (signal(SignalKind::interrupt()), signal(SignalKind::terminate()), reloads)
    else {
        return std::future::pending().await;
    };
    loop {
        tokio::select! {
            _ = interrupt.recv() => return,
            _ = terminate.recv() => return,
            _ = hangup.recv() => for line in reload_report(app.reload().await) {
                eprintln!("ampulexd: {line}");
            },
        }
    }
}

#[cfg(not(unix))]
struct Reloads;

#[cfg(not(unix))]
fn listen_for_reloads() -> Reloads {
    Reloads
}

#[cfg(not(unix))]
async fn wait_for_shutdown(_: &Arc<App>, _: Reloads) {
    let interrupted = async {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    };
    #[cfg(windows)]
    tokio::select! {
        () = interrupted => {}
        () = ampulex_platform::service::stop_requested() => {}
    }
    #[cfg(not(windows))]
    interrupted.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<Option<Arguments>, String> {
        parse_arguments(arguments.iter().map(ToString::to_string))
    }

    /// A server on this machine that answers one datagram with what it got,
    /// marked as a reply or not.
    struct FakeDnsServer {
        address: SocketAddr,
        thread: std::thread::JoinHandle<()>,
    }

    impl FakeDnsServer {
        fn start(marks_reply: bool) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = socket.local_addr().unwrap();
            let thread = std::thread::spawn(move || {
                let mut message = [0; 512];
                let (length, client) = socket.recv_from(&mut message).unwrap();
                message[2] |= u8::from(marks_reply) << 7;
                socket.send_to(&message[..length], client).unwrap();
            });
            Self { address, thread }
        }
    }

    #[cfg(feature = "proxy")]
    #[test]
    fn the_root_key_is_the_one_of_the_ca_in_use() {
        let directory = std::env::temp_dir().join(format!("ampulexd-ca-key-{}", std::process::id()));
        let paths = Paths {
            config: directory.join("ampulex.toml"),
            data: directory.join("data"),
            panel: None,
            proxy: None,
            cache: None,
        };
        let (beside, inside) = (directory.join("data-proxy"), directory.join("data/proxy"));
        let put = |directory: &Path, files: &[&str]| {
            std::fs::create_dir_all(directory).unwrap();
            for file in files {
                std::fs::write(directory.join(file), "pem").unwrap();
            }
        };
        let both = ["root-cert.pem", "root-key.pem"];
        // Which directory holds what, and where the key in use is.
        for (in_beside, in_inside, expected) in [
            (&[][..], &[][..], Err("there is no root key at")),
            (&both[..], &[][..], Ok(&beside)),
            (&[][..], &both[..], Ok(&inside)),
            (&both[..1], &[][..], Err("there is no root key at")),
            (&both[..], &both[..], Err("there is a CA in")),
            // The CA in use has its key offline, and an earlier one has not.
            (&both[..1], &both[..], Err("there is a CA in")),
            (&both[..], &both[..1], Err("there is a CA in")),
        ] {
            let _ = std::fs::remove_dir_all(&directory);
            put(&beside, in_beside);
            put(&inside, in_inside);
            let found = root_key(&paths);
            let is_expected = match (&found, expected) {
                (Ok(found), Ok(in_use)) => *found == in_use.join("root-key.pem"),
                (Err(error), Err(words)) => error.contains(words),
                _ => false,
            };
            assert!(
                is_expected,
                "beside {in_beside:?}, inside {in_inside:?}: {found:?} | expected: {expected:?}"
            );
        }
        // Said which, the other one does not matter.
        let chosen = Paths { proxy: Some(inside.clone()), ..paths };
        put(&inside, &both);
        assert_eq!(root_key(&chosen), Ok(inside.join("root-key.pem")));
        let _ = std::fs::remove_dir_all(directory);
    }

    #[test]
    fn health_needs_a_reply_to_its_question() {
        for (marks_reply, is_healthy) in [(true, true), (false, false)] {
            let server = FakeDnsServer::start(marks_reply);
            let result = ask_dns(server.address, Duration::from_secs(10));
            assert_eq!(result.is_ok(), is_healthy, "{result:?}");
            server.thread.join().unwrap();
        }
    }

    #[test]
    fn health_asks_an_address_that_this_machine_reaches() {
        for (listening, expected) in [
            (&["0.0.0.0:53", "[::]:53"][..], Some("127.0.0.1:53")),
            (&["[::]:5353"], Some("[::1]:5353")),
            (&["192.168.1.2:53", "127.0.0.1:53"], Some("127.0.0.1:53")),
            (&["192.168.1.2:53"], Some("192.168.1.2:53")),
            (&[], None),
        ] {
            let listening: Vec<SocketAddr> = listening.iter().map(|a| a.parse().unwrap()).collect();
            let expected = expected.map(|a| a.parse().unwrap());
            assert_eq!(local_target(&listening), expected, "{listening:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_reload_prints_its_warnings() {
        let applied = ampulex_protocol::api::Applied {
            revision: "1".into(),
            warnings: vec!["server.workers takes effect after a restart".into()],
            panel: Default::default(),
        };
        assert_eq!(
            reload_report(Ok(applied)),
            ["configuration reloaded", "server.workers takes effect after a restart"]
        );
        let failure = ampulex_api::ApiFailure::new(422, "invalid port");
        assert_eq!(reload_report(Err(failure)), ["configuration not reloaded: invalid port"]);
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
        let paths = parse(&["--data", "some/place/"]).unwrap().unwrap().paths;
        // Equal paths can differ in the slash at the end, so this compares text.
        assert_eq!(paths.data.as_os_str(), expected.as_os_str());
        let ca = paths.proxy(true);
        assert_eq!(ca.parent(), expected.parent(), "the CA in {ca:?} | expected: beside the data");
        let error = parse(&["--data", ""]).err().unwrap();
        assert!(error.contains("invalid path: \"\""), "{error}");
    }

    #[test]
    fn the_configuration_can_ask_for_more_than_one_worker() {
        let path = std::env::temp_dir().join(format!("ampulex-workers-{}.toml", std::process::id()));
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
    fn the_setup_prefers_an_address_that_other_devices_reach() {
        for (panels, expected) in [
            (&["127.0.0.1:8053", "192.168.1.2:8053", "[::1]:8053"][..], "192.168.1.2:8053"),
            (&["127.0.0.1:8053", "[::1]:8053", "[fd00::2]:8053"], "[fd00::2]:8053"),
            (&["[::1]:8053", "127.0.0.1:8053"], "[::1]:8053"),
            (&["0.0.0.0:8053", "[::]:8053"], "<this server>:8053"),
            (&[], "<this server>:8053"),
        ] {
            assert_eq!(setup_address(panels.iter().copied()), expected, "{panels:?}");
        }
    }

    /// An output that refuses every byte.
    struct FakeFailingOutput(std::io::ErrorKind);

    impl Write for FakeFailingOutput {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn only_a_closed_pipe_is_no_failure() {
        use std::io::ErrorKind;
        assert_eq!(write_output(&mut FakeFailingOutput(ErrorKind::BrokenPipe), "text"), Ok(()));
        let error = write_output(&mut FakeFailingOutput(ErrorKind::StorageFull), "text").unwrap_err();
        assert!(error.contains("cannot write the output"), "{error}");
    }

    #[test]
    fn the_setup_link_speaks_what_the_panel_speaks() {
        for (tls, expected) in [
            (TlsMode::Auto, "https://10.0.0.1:8053/#setup=abc"),
            (TlsMode::Required, "https://10.0.0.1:8053/#setup=abc"),
            (TlsMode::Off, "http://10.0.0.1:8053/#setup=abc"),
        ] {
            assert_eq!(setup_link(tls, "10.0.0.1:8053", "abc"), expected, "{tls:?}");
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
            (&["backup"], "missing file | expected: ampulexd backup <file>"),
            (&["restore", "a", "b"], "unexpected argument: \"b\""),
            (&["restore", "a", "--with-log"], "expected: with the command backup"),
        ] {
            let error = parse(bad).err().unwrap();
            assert!(error.contains(expected), "{error}");
        }
    }
}
